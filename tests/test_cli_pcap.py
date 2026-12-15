import json
from pathlib import Path

import pytest
from scapy.config import conf
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

from netguard.cli import main
from netguard.config import load_config
from samples.generate_samples import M1, M2, fixtures, generate


def test_demo_and_benign(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    generate(tmp_path)
    output = tmp_path / "test.jsonl"

    def run(name: str) -> int:
        return main(["--pcap", str(tmp_path / f"{name}.pcap"), "--output", str(output)])

    assert run("normal") == 0
    assert output.read_bytes() == b""
    assert run("demo") == 0
    events = [json.loads(line) for line in output.read_text().splitlines()]
    assert len(events) == len({e["rule_id"] for e in events}) == 8
    assert all(
        e["interface_or_file"] == "demo.pcap"
        and e["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        for e in events
    )
    assert events[0]["timestamp"] == "2026-12-14T10:00:00.187Z"
    assert [e["timestamp"] for e in events] == sorted(e["timestamp"] for e in events)
    assert "example.test" not in output.read_text()
    assert "Packets: 62 | Errors: 0 | Alerts: 8" in capsys.readouterr().out
    assert run("scan") == 0
    assert len(output.read_text().splitlines()) == 10


def test_overrides(tmp_path: Path) -> None:
    generate(tmp_path)
    config = tmp_path / "override.yaml"
    config.write_text(
        # The combined trace visits HTTPS once before the 15 distinct test ports.
        "arp: {enabled: false}\ndns: {enabled: false}\nscan: {unique_ports_threshold: 17}\n"
    )
    output = tmp_path / "one.jsonl"
    assert (
        main(
            [
                "--pcap",
                str(tmp_path / "demo.pcap"),
                "--output",
                str(output),
                "--config",
                str(config),
            ]
        )
        == 0
    )
    assert json.loads(output.read_text())["rule_id"] == "NET-SCAN-002"


@pytest.mark.parametrize(
    "data",
    [
        "nope",
        "scan: {bad: 1}",
        "dns: {enabled: 0}",
        "dns: {entropy_threshold: .nan}",
        "arp: {burst_threshold: -1}",
        "arp: {whitelist: {not_an_ip: foo}}",
        "arp: {whitelist: {'192.0.2.1': x}}",
        "scan: {window_seconds: true}",
        "a: [",
    ],
)
def test_reject_config(tmp_path: Path, data: str) -> None:
    f = tmp_path / "bad.yaml"
    f.write_text(data)
    with pytest.raises(ValueError):
        load_config(f)


def test_cli_errors_and_source_preserved(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "unknown.pcap"
    out = tmp_path / "out"
    args = ["--pcap", str(source), "--output", str(out)]
    assert main(args) == 2 and not out.exists()
    source.write_bytes(b"bad capture")
    assert main(args) == 2
    assert main(["--pcap", str(source), "--output", str(source)]) == 2
    assert source.read_bytes() == b"bad capture"
    assert main(["--pcap", str(source), "--output", str(tmp_path)]) == 2
    with pytest.raises(SystemExit):
        main([*args, "--interface", "mock"])
    with pytest.raises(SystemExit):
        main([])
    assert "Traceback" not in capsys.readouterr().err


def test_skip_bad_frames_and_resume(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = tmp_path / "truncated.pcap"
    bad = Ether(src=M1, dst=M2, type=0x0800) / Raw(b"\x45")
    good = fixtures()["arp"]
    wrpcap(str(source), [good[1], bad, good[2]])
    output = tmp_path / "out.jsonl"
    assert main(["--pcap", str(source), "--output", str(output)]) == 0
    assert json.loads(output.read_text())["rule_id"] == "NET-ARP-001"
    logged = capsys.readouterr()
    assert "Packets: 3 | Errors: 1 | Alerts: 1" in logged.out
    assert "Skipped malformed frame #2" in logged.err


def test_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def denied(**_kwargs: object) -> None:
        raise PermissionError()

    monkeypatch.setattr(conf, "L2listen", denied)
    assert main(["--interface", "mock", "--output", str(tmp_path / "alerts")]) == 2
    err = capsys.readouterr().err
    assert "CAP_NET_RAW" in err and "sudo" in err and "Traceback" not in err


def test_mock_live_interrupt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Fake:
        closed = False
        frames = iter(fixtures()["arp"][:3])

        def select(self, sockets: list[object], remain: float) -> list[object]:
            return sockets

        def recv(self) -> Packet:
            frame = next(self.frames, None)
            if frame is None:
                raise KeyboardInterrupt
            return frame

        def close(self) -> None:
            self.closed = True

    fake = Fake()

    def listen(iface: str, promisc: bool) -> Fake:
        assert iface == "mock" and not promisc
        return fake

    monkeypatch.setattr(conf, "L2listen", listen)
    out = tmp_path / "out.jsonl"
    assert main(["--interface", "mock", "--output", str(out)]) == 0
    assert fake.closed and json.loads(out.read_text())["interface_or_file"] == "mock"
    assert "Packets: 3 | Errors: 0 | Alerts: 1" in capsys.readouterr().out
