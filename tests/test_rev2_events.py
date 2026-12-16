"""Offline observations and retention checks. No Scapy dependency."""

import json
import subprocess
import sys
from io import StringIO
from pathlib import Path

import pytest

from netguard.cli import main
from netguard.config import load_config
from netguard.dashboard import render_dashboard
from netguard.detectors.context import BindingDetector, DhcpDetector, EchoDetector
from netguard.models import PacketContext, SecurityAlert, Severity
from netguard.outputs import Reporter
from netguard.rotation import RotatingLog, archive

ROOT = Path(__file__).resolve().parents[1]
CONF = ROOT / "config" / "synthetic.yaml"
A, B, S = "192.0.2.10", "192.0.2.20", "192.0.2.1"
T = PacketContext(1234.5, "synthetic")


def test_demo_no_sockets_or_packet_import(tmp_path: Path) -> None:
    code = """
import sys
def block(e,a):
    if e.startswith('socket.') or (e=='import' and a[0].startswith('scapy')):
        raise RuntimeError(e)
sys.addaudithook(block)
from netguard.cli import main
assert main(sys.argv[1:])==0
assert 'netguard.capture' not in sys.modules
"""
    full, urgent, view = (tmp_path / s for s in ("full.jsonl", "urgent.jsonl", "report.html"))
    run = subprocess.run(
        [
            sys.executable,
            "-c",
            code,
            "--demo-incidents",
            "--config",
            str(CONF),
            "--profile",
            "office",
            "--output",
            str(full),
            "--siem",
            str(urgent),
            "--dashboard",
            str(view),
        ],
        capture_output=True,
        timeout=15,
        cwd=ROOT,
    )
    assert run.returncode == 0, run.stderr
    alerts = [json.loads(line) for line in full.read_text().splitlines()]
    assert len(alerts) == 5
    assert [a["incident_id"] for a in alerts] == [1, 1, 2, 3, 4]
    assert [a for a in alerts if a["severity"] == "HIGH"] == [
        json.loads(line) for line in urgent.read_text().splitlines()
    ]
    assert alerts[3]["expected_role"] == "laptop" and alerts[3]["binding"] == "ip_only"
    assert alerts[3]["destination_role_hint"] == "printer"
    assert alerts[4]["binding"] == "conflict" and alerts[4]["expected_role"] == "printer"
    html = view.read_text(encoding="utf8")
    assert html.count('class="incident"') == 4 and "× 2" in html
    assert "Alert groups · 4" in html and "Device inventory mismatch" in html
    assert "Expected device · laptop" in html and "Target inferred from IP · printer" in html
    assert "Unlisted DHCP server" in html and "ICMP echo request burst" in html
    assert alerts[0]["run_id"] in html and "office" in html
    assert not any(
        word in html for word in ("192.0.2.", "02:00:00:", "<script", "https:", str(tmp_path))
    )


@pytest.mark.parametrize("kind", [2, 5, 6])
def test_server_not_relay(kind: int) -> None:
    d = DhcpDetector(load_config(CONF)["dhcp"])
    assert not d.observe(A, kind, [S], T)
    alert = d.observe(S, kind, [A], T)[0]
    assert alert.rule_id == "NET-DHCP-001" and alert.server_id == A
    assert not DhcpDetector(load_config()["dhcp"]).observe(A, kind, [A], T)


@pytest.mark.parametrize("ids", [[], [S, S], ["0.0.0.0"], ["bad"], ["255.255.255.255"]])
def test_bad_server_id(ids: list[str]) -> None:
    d = DhcpDetector(load_config(CONF)["dhcp"])
    assert d.observe(A, 5, ids, T)[0].rule_id == "NET-DHCP-002"
    assert not d.observe(A, 3, ids, T)


def test_echo_boundaries_and_reset() -> None:
    d = EchoDetector({"window_seconds": 2, "threshold": 3})
    for src, dst, t in [(A, B, 0), (S, B, 0), (A, S, 0), (A, B, 1), (A, B, 2)]:
        assert not d.observe(src, dst, PacketContext(t, "demo"))
    alert = d.observe(A, B, PacketContext(2.1, "demo"))[0]
    assert alert.count == alert.threshold == 3 and alert.window_seconds == 2
    assert not d.observe(A, B, PacketContext(2.2, "demo"))
    for t in (5, 5.1):
        assert not d.observe(A, B, PacketContext(t, "demo"))
    assert d.observe(A, B, PacketContext(5.2, "demo"))


def test_binding_and_record_context() -> None:
    cfg = load_config(CONF)["inventory"]
    d = BindingDetector(cfg)
    mac = cfg["devices"][A]["mac"]
    assert not d.observe(A, mac, T) and not d.observe("192.0.2.88", mac, T)
    assert d.observe(B, mac, T)[0].binding == "conflict"
    stream = StringIO()
    r = Reporter(stream, devices=cfg["devices"])
    r.send(
        SecurityAlert(
            T.iso(), "NET-ARP-002", "demo", Severity.MEDIUM, A, "demo", "private", observed_mac=mac
        )
    )
    assert json.loads(stream.getvalue())["binding"] == "match"


def test_profiles_are_independent() -> None:
    assert load_config(profile="guest")["icmp"]["threshold"] == 60
    assert not load_config(profile="guest")["inventory"]["enabled"]
    assert load_config(CONF, "office")["icmp"]["threshold"] == 6
    assert load_config(profile="office")["icmp"]["threshold"] == 24
    assert not load_config()["inventory"]["devices"]
    with pytest.raises(ValueError):
        load_config(profile="../other")


@pytest.mark.parametrize(
    "text",
    [
        "logging: {backups: true}",
        "logging: {backups: 51}",
        "logging: {max_bytes: -1}",
        "icmp: {threshold: 1}",
        "icmp: {window_seconds: 0}",
        "dhcp: {trusted_servers: [not-ip]}",
        "inventory: {devices: {test: {}}}",
        "inventory: {devices: {'192.0.2.1': {mac: 'ff:ff:ff:ff:ff:ff', role: laptop}}}",
        "inventory: {devices: {'192.0.2.1': {mac: '02:00:00:00:00:10', role: person}}}",
    ],
)
def test_profile_errors(text: str, tmp_path: Path) -> None:
    f = tmp_path / "test.yaml"
    f.write_text(text)
    with pytest.raises(ValueError):
        load_config(f)


def test_retention_reopen_and_bytes(tmp_path: Path) -> None:
    f = tmp_path / "events.jsonl"
    row = '"\u00a3"' + chr(10)
    for i in range(8):
        log = RotatingLog(f, 10, 2)
        log.write(row if i < 2 else json.dumps(i) * 5 + chr(10))
        log.close()
        if i == 1:
            assert f.stat().st_size == 10 and not archive(f).exists()
    assert [
        path.read_text().strip() for path in (f, archive(f) / "1.jsonl", archive(f) / "2.jsonl")
    ] == ["77777", "66666", "55555"]
    assert len(list(archive(f).glob("*.jsonl"))) == 2


def test_rotation_both_streams_and_collision(tmp_path: Path) -> None:
    full, high = tmp_path / "all", tmp_path / "high"
    cfg = tmp_path / "settings.yaml"
    cfg.write_text("logging: {max_bytes: 1024, backups: 2}")
    args = ["--demo", "--output", str(full), "--config", str(cfg), "--siem", str(high)]
    for _ in range(5):
        assert main(args) == 0
    for f in (full, high):
        parts = [f, *archive(f).glob("*.jsonl")]
        assert len(parts) == 3
        for part in parts:
            assert 0 < part.stat().st_size <= 1024
            assert all(json.loads(row)["rule_id"] for row in part.read_text().splitlines())
    forbidden = archive(full) / "1.jsonl"
    before = forbidden.read_bytes()
    assert main(["--demo", "--output", str(full), "--siem", str(forbidden)]) == 2
    assert forbidden.read_bytes() == before


def test_unmanaged_backup_is_preserved(tmp_path: Path) -> None:
    f = tmp_path / "log"
    archive(f).mkdir()
    other = archive(f) / "1.jsonl"
    other.write_text("owner")
    assert main(["--demo", "--output", str(f)]) == 2
    assert other.read_text() == "owner" and not f.exists()


def test_bounded_html_groups() -> None:
    r = Reporter(StringIO())
    for i in range(130):
        r.send(
            SecurityAlert(
                T.iso(), "NET-ARP-001", "demo", Severity.HIGH, f"192.0.2.{i + 1}", "demo", "private"
            )
        )
    assert r.incidents.overflow == 2 and len(r.incidents.items) == 128
    assert "Alerts outside the groups shown above · 2" in render_dashboard(r)


def test_profile_duplicate_key(tmp_path: Path) -> None:
    f = tmp_path / "test.yaml"
    f.write_text("icmp: {threshold: 5, threshold: 25}")
    with pytest.raises(ValueError, match="Duplicate"):
        load_config(f)


def test_demo_separate_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["--demo-incidents"]) == 0
    assert (tmp_path / "synthetic-incidents.jsonl").is_file()
    assert not (tmp_path / "alerts.jsonl").exists()


def test_single_oversize_record(tmp_path: Path) -> None:
    path = tmp_path / "log"
    log = RotatingLog(path, 10, 1)
    log.write(json.dumps("Z" * 12) + chr(10))
    log.write("42" + chr(10))
    log.close()
    assert json.loads(path.read_text()) == 42
    assert json.loads((archive(path) / "1.jsonl").read_text()) == "Z" * 12
