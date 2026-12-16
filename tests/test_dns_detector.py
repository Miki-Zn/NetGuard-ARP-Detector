import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP

from netguard.config import load_config
from netguard.detectors.dns import DnsDetector, shannon_entropy
from netguard.models import PacketContext
from samples.generate_samples import A, B


def test_entropy() -> None:
    assert shannon_entropy(b"") == shannon_entropy(b"aaa") == 0
    assert shannon_entropy(b"aabb") == 1
    assert shannon_entropy(bytes(range(16))) == 4


def test_packet_roundtrip_client() -> None:
    detector = DnsDetector({**load_config()["dns"], "nxdomain_threshold": 1})
    q = DNSQR(qname="missing.example.test")
    request = IP(src=A, dst=B) / UDP(sport=54000, dport=53) / DNS(id=7, qd=q)
    reply = IP(src=B, dst=A) / UDP(sport=53, dport=54000) / DNS(id=7, qr=1, rcode=3, qd=q)
    assert not detector.process_packet(IP(bytes(request)), PacketContext(1, "test"))
    (event,) = detector.process_packet(IP(bytes(reply)), PacketContext(2, "test"))
    assert event.client_ip == A and event.src_ip == B


@pytest.mark.parametrize("kind", [1, 28, 16, 10, 15])
def test_query_types_and_limits(kind: int) -> None:
    d = DnsDetector(load_config()["dns"])

    def check(label: str) -> list[str]:
        pkt = (
            IP(src=A, dst=B)
            / UDP(sport=54000, dport=53)
            / DNS(qd=DNSQR(qtype=kind, qname=label + ".example.test"))
        )
        return [a.rule_id for a in d.process_packet(pkt, PacketContext(1, "file"))]

    assert check("a" * 45) == []
    assert check("a" * 46) == ([] if kind == 15 else ["NET-DNS-001"])
    assert check("0123456789abcdef") == ([] if kind == 15 else ["NET-DNS-002"])


def test_nx_threshold_by_source_rearm() -> None:
    d = DnsDetector({**load_config()["dns"], "nxdomain_threshold": 2})

    def hit(src: str, time: float, code: int = 3) -> list[str]:
        pkt = IP(src=src, dst="192.0.2.3") / UDP(sport=53, dport=54321) / DNS(qr=1, rcode=code)
        return [a.rule_id for a in d.process_packet(pkt, PacketContext(time, "file"))]

    assert not hit(A, 0) and not hit(A, 5, 0) and not hit(B, 10)
    assert not hit(A, 60)
    assert hit(A, 61) == ["NET-DNS-003"]
    assert not hit(A, 62)
    assert not hit(A, 125)
    assert hit(A, 126) == ["NET-DNS-003"]
    d.expire(200)
    assert not d.nx.seen
