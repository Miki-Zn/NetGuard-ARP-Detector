import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6

from netguard.config import load_config
from netguard.detectors.base import Window
from netguard.detectors.scan import ScanDetector
from netguard.models import PacketContext
from samples.generate_samples import A, B


def detector() -> ScanDetector:
    return ScanDetector(
        {**load_config()["scan"], "unique_ports_threshold": 2, "unique_hosts_threshold": 2}
    )


@pytest.mark.parametrize("proto", ["TCP", "UDP"])
def test_both_axes_and_duplicates(proto: str) -> None:
    d = detector()

    def observe(host: str, port: int, t: float) -> list[str]:
        layer = TCP(dport=port, flags="S") if proto == "TCP" else UDP(dport=port)
        return [
            a.rule_id
            for a in d.process_packet(IP(src=A, dst=host) / layer, PacketContext(t, "demo"))
        ]

    assert not observe(B, 80, 0)
    assert not observe(B, 80, 5)
    assert observe(B, 81, 12) == ["NET-SCAN-001"]
    assert observe("192.0.2.3", 81, 13) == ["NET-SCAN-002"]
    assert not observe(B, 82, 14)
    d.expire(25)
    assert not any(w.counts for w in d.windows)


def test_expiry_flags_and_protocols() -> None:
    d = detector()
    for i, (time, flags) in enumerate(
        [(0, "S"), (1, "SA"), (2, "A"), (3, "R"), (4, "F"), (10, "S")]
    ):
        assert not d.process_packet(
            IP(src=A, dst=B) / TCP(dport=80 + i, flags=flags), PacketContext(time, "demo")
        )
    assert not d.process_packet(IP(src=A, dst=B) / UDP(dport=90), PacketContext(11, "demo"))
    assert not d.process_packet(
        IP(src=B, dst=A) / TCP(dport=90, flags="S"), PacketContext(11, "demo")
    )


def test_ipv6() -> None:
    d = detector()
    ip = IPv6(src="2001:db8::1", dst="2001:db8::2")
    ctx = PacketContext(1, "demo")
    assert not d.process_packet(ip / UDP(dport=10), ctx)
    assert d.process_packet(ip / UDP(dport=11), ctx)[0].rule_id == "NET-SCAN-001"


def test_bounded_and_late() -> None:
    w = Window(10, 2, capacity=32)
    for i in range(500):
        w.hit(i, 20)
    assert len(w.counts) == len(w.seen) == 32
    assert w.evictions == 468
    assert not w.hit(499, 9)
    w.expire(30)
    assert not w.seen and not w.counts
