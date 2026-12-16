"""Report integration with no network or Scapy dependency."""

import json
import re
import subprocess
import sys
from io import StringIO
from pathlib import Path

import pytest

from netguard.cli import main
from netguard.dashboard import render_dashboard
from netguard.models import SecurityAlert, Severity
from netguard.outputs import Reporter


def test_demo_offline(tmp_path: Path) -> None:
    guard = """
import sys
blocked = []
def forbid(event,args):
    if event.startswith("socket.") or (event == "import" and args[0].startswith("scapy")):
        blocked.append(event)
        raise AssertionError(event)
sys.addaudithook(forbid)
from netguard.cli import main
assert main(sys.argv[1:]) == 0
assert not blocked and "netguard.capture" not in sys.modules
"""
    full, important, view = (tmp_path / s for s in ("all.jsonl", "high.jsonl", "result.html"))
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            guard,
            "--demo",
            "--output",
            str(full),
            "--siem",
            str(important),
            "--dashboard",
            str(view),
        ],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    records = [json.loads(line) for line in full.read_text().splitlines()]
    assert len(records) == 27 and "example.test" not in full.read_text()
    assert records[-1] == json.loads(important.read_text())
    assert records[-1]["severity"] == "HIGH" and records[-1]["rule_id"] == "NET-DNS-004"
    html = view.read_text(encoding="utf-8")
    assert "Synthetic demo" in html and "NET-DNS-004" in html
    assert "default-src 'none'" in html and "<script" not in html
    assert "192.0.2." not in html and "example.test" not in html and "https:" not in html


def test_offline_example(tmp_path: Path) -> None:
    config = Path(__file__).resolve().parents[1] / "config" / "offline-example.yaml"
    output = tmp_path / "demo.jsonl"
    assert main(["--demo", "--config", str(config), "--output", str(output)]) == 0
    nx, high = [json.loads(line) for line in output.read_text().splitlines()]
    assert nx["client_ip"] == "192.0.2.10" and nx["rule_id"] == "NET-DNS-003"
    assert high["rule_id"] == "NET-DNS-004" and high["severity"] == "HIGH"


def test_only_high_and_critical() -> None:
    full, high = StringIO(), StringIO()
    r = Reporter(full, siem=high)
    assert "No rules triggered" in render_dashboard(r)
    for level in Severity:
        r.send(SecurityAlert("event", "<script>", "test", level, "192.0.2.3", "demo", "private"))
    assert [json.loads(line)["severity"] for line in high.getvalue().splitlines()] == [
        "HIGH",
        "CRITICAL",
    ]
    assert len(full.getvalue().splitlines()) == 4
    html = render_dashboard(r)
    assert "<script>" not in html and "private" not in html


def test_destinations(tmp_path: Path) -> None:
    full = tmp_path / "events.jsonl"
    dashboard = tmp_path / "report.html"
    dashboard.write_text("owner file")
    args = ["--demo", "--output", str(full)]
    assert main([*args, "--siem", str(full)]) == 2
    assert main([*args, "--dashboard", str(dashboard)]) == 2
    assert main([*args, "--dashboard", str(tmp_path / "other.txt")]) == 2
    assert main([*args, "--config", str(dashboard), "--siem", str(dashboard)]) == 2
    assert not full.exists() and dashboard.read_text() == "owner file"


@pytest.mark.parametrize("source", ["--interface", "--pcap"])
def test_demo_has_no_other_source(source: str) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--demo", source, "mock"])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "synthetic, title", [(True, "Synthetic demo"), (False, "Analysis summary")]
)
def test_english_only_dashboard(synthetic: bool, title: str) -> None:
    html = render_dashboard(Reporter(StringIO()), synthetic=synthetic)
    assert '<html lang="en">' in html and f"<h1>{title}</h1>" in html
    assert "Alerts by severity" in html and "Alerts by rule" in html
    assert "No alerts were recorded during this run." in html
    assert not re.search(r"[\u0400-\u04ff]|<select\b|hreflang=|language switch", html, re.I)
