"""Only in-memory, synthetic decoder fixtures. No capture device or external files."""

import json
from pathlib import Path

from scapy.layers.inet import ICMP, IP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

from netguard.cli import main
from netguard.config import load_config
from netguard.detectors.context import DhcpDetector, EchoDetector
from netguard.models import PacketContext

A, B = "192.0.2.10", "192.0.2.20"
M, N = "02:00:00:00:00:10", "02:00:00:00:00:20"
C = Path(__file__).resolve().parents[1] / "config" / "synthetic.yaml"


def reply(options: bytes) -> Packet:
    frame = Ether(src=M, dst=N) / IP(src=A, dst=B) / UDP(sport=67, dport=68)
    return frame / Raw(bytes([2]) + bytes(235) + bytes.fromhex("63825363") + options)


def test_decoder(tmp_path: Path) -> None:
    trace = tmp_path / "generated.pcap"
    out = tmp_path / "result.jsonl"
    frames = [
        reply(bytes.fromhex(x))
        for x in (
            "3501023604c0000201ff",
            "3501053604c0000202ff",
            "350106ff",
            "350103ff",
            "3501053604c000",
        )
    ]
    frames.extend(Ether(src=M, dst=N) / IP(src=A, dst=B) / ICMP(type=8, code=0) for _ in range(8))
    frames.append(Ether(src=M, dst=N) / ARP(op=1, psrc=B, pdst=A, hwsrc=M, hwdst=N))
    for i, f in enumerate(frames):
        f.time = 1797242400 + i / 10
    wrpcap(str(trace), frames)
    assert main(["--pcap", str(trace), "--config", str(C), "--output", str(out)]) == 0
    alerts = [json.loads(row) for row in out.read_text().splitlines()]
    assert [a["rule_id"] for a in alerts] == [
        "NET-DHCP-001",
        "NET-DHCP-002",
        "NET-ICMP-001",
        "NET-ASSET-001",
    ]


def test_no_echo_replies_or_unrelated_datagrams() -> None:
    d = EchoDetector({"threshold": 2, "window_seconds": 3})
    dhcp = DhcpDetector(load_config(C)["dhcp"])
    t = PacketContext(123, "test")
    for _ in range(3):
        assert not d.process_packet(IP(src=A, dst=B) / ICMP(type=0), t)
        assert not dhcp.process_packet(
            IP(src=A, dst=B) / UDP(sport=67, dport=68) / Raw(bytes(245)), t
        )
    assert not d.burst.seen
