"""Exercise the actual fixture writer and CLI with network use forbidden."""

import subprocess
import sys
from pathlib import Path


def test_offline_process_without_network(tmp_path: Path) -> None:
    guard = """
import sys
from pathlib import Path
attempts = []
def forbid(event, args):
    if event in {"socket.connect", "socket.sendto", "socket.sendmsg", "socket.getaddrinfo", "socket.gethostbyname"}:
        attempts.append(event)
        raise AssertionError(event)
sys.addaudithook(forbid)
from samples.generate_samples import generate
from netguard.cli import main
from scapy.config import conf
def forbidden(*args, **kwargs):
    raise AssertionError('No live sockets in offline mode')
conf.L2listen = conf.L2socket = conf.L3socket = conf.L3socket6 = forbidden
folder = Path(sys.argv[1])
generate(folder)
assert main(["--pcap", str(folder/"demo.pcap"), "--output", str(folder/"audit.jsonl")]) == 0
assert not attempts, attempts
"""
    run = subprocess.run(
        [sys.executable, "-c", guard, str(tmp_path)],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert "Packets: 62 | Errors: 0 | Alerts: 8" in run.stdout
