"""Only structured synthetic observations, no packet library or capture files."""

from dataclasses import replace
from pathlib import Path

import pytest

from netguard.config import load_config
from netguard.detectors.dns import DnsDetector, DnsMessage
from netguard.detectors.scan import ScanDetector
from netguard.models import PacketContext

A, B, R = "192.0.2.10", "192.0.2.11", "192.0.2.53"
HEX = b"0123456789abcdef" * 2
LONG = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijk"
Q = DnsMessage(A, R, "UDP", 52000, 53, 12, ((b"missing.example.test.", 1, 1),))
NX = DnsMessage(R, A, "UDP", 53, 52000, 12, Q.questions, True, 3)


def ctx(t: float) -> PacketContext:
    return PacketContext(t, "synthetic")


def detector(**settings: object) -> DnsDetector:
    return DnsDetector({**load_config()["dns"], "nxdomain_threshold": 1, **settings})


@pytest.mark.parametrize(
    "line",
    [
        "scan: {trusted_sources: [0.0.0.0/0]}",
        "scan: {trusted_sources: [192.0.2.3/24]}",
        "scan: {trusted_sources: [scanner]}",
        "dns: {trusted_domains: ['*.test']}",
        "dns: {trusted_domains: [test]}",
        "dns: {cloud_domains: [a..example]}",
        "dns: {dnsbl_zones: [123]}",
        "dns: {trusted_domains: example.test}",
        "dns: {tunnel_threshold: 1}",
    ],
)
def test_config_errors(tmp_path: Path, line: str) -> None:
    path = tmp_path / "overrides.yaml"
    path.write_text(line)
    with pytest.raises(ValueError):
        load_config(path)


def test_scan_trust_is_source_only(tmp_path: Path) -> None:
    path = tmp_path / "overrides.yaml"
    path.write_text('scan: {trusted_sources: ["192.0.2.10", "2001:db8::/64"]}')
    cfg = load_config(path)
    d = ScanDetector({**cfg["scan"], "unique_ports_threshold": 1, "unique_hosts_threshold": 1})
    for src in (A, "2001:db8::1"):
        assert not d.observe(src, R, "UDP", 53, ctx(0))
    assert not any(w.seen for w in d.windows)
    assert len(d.observe(B, A, "TCP", 443, ctx(1))) == 2
    assert DnsDetector(cfg["dns"]).observe(
        replace(Q, questions=((LONG + b".example.test", 1, 1),)), ctx(0)
    )


def test_profiles_and_boundaries(tmp_path: Path) -> None:
    path = tmp_path / "overrides.yaml"
    path.write_text("""dns:
  trusted_domains: [CDN.Example.Test.]
  cloud_domains: [cloud.example.test]
  dnsbl_zones: [bl.example.test]
""")
    d = DnsDetector(load_config(path)["dns"])

    def warnings(zone: bytes, kind: int = 1, label: bytes = HEX) -> list[str]:
        msg = replace(Q, questions=((label + b"." + zone, kind, 1),))
        return [a.rule_id for a in d.observe(msg, ctx(1))]

    assert not warnings(b"assets.Cdn.example.test.")
    assert warnings(b"notcdn.example.test")
    assert warnings(b"cdn.example.test.invalid")
    assert not warnings(b"cloud.example.test", 28)
    assert warnings(b"cloud.example.test", 16)
    assert warnings(b"cloud.example.test", 1, LONG)
    assert not warnings(b"bl.example.test", 16)
    assert warnings(b"bl.example.test", 28)
    mixed = replace(
        Q, questions=((HEX + b".cdn.example.test", 1, 1), (LONG + b".example.test", 1, 1))
    )
    assert len(d.observe(mixed, ctx(1))) == 2


def test_confirmed_clients_not_combined() -> None:
    d = detector(nxdomain_threshold=2)
    assert not d.observe(Q, ctx(1))
    assert not d.observe(replace(Q, src=B), ctx(2))
    assert not d.observe(NX, ctx(3))
    assert not d.observe(replace(NX, dst=B), ctx(4))
    assert not d.observe(Q, ctx(5))
    (event,) = d.observe(replace(NX, questions=((b"MISSING.EXAMPLE.TEST", 1, 1),)), ctx(6))
    assert event.client_ip == A and event.src_ip == R
    assert event.count == 2 and not d.pending
    assert "missing" not in repr(event.as_dict()).lower()


@pytest.mark.parametrize(
    "reply",
    [
        replace(NX, transaction=13),
        replace(NX, dport=1234),
        replace(NX, protocol="TCP"),
        replace(NX, src=B),
        replace(NX, dst=B),
        replace(NX, questions=()),
        replace(NX, questions=((b"other.example.test", 1, 1),)),
        replace(NX, questions=((b"missing.example.test", 28, 1),)),
    ],
)
def test_no_guess(reply: DnsMessage) -> None:
    d = detector()
    d.observe(Q, ctx(1))
    (event,) = d.observe(reply, ctx(2))
    assert "client_ip" not in event.as_dict()
    assert d.observe(NX, ctx(3))[0].client_ip == A


def test_late_query_does_not_extend_correlation() -> None:
    d = detector()
    d.expire(9)
    d.observe(Q, ctx(1))
    assert d.observe(NX, ctx(12))[0].client_ip is None


def test_expiry_and_consumption() -> None:
    d = detector()
    d.observe(Q, ctx(0))
    assert d.observe(NX, ctx(10))[0].client_ip is None
    d.observe(Q, ctx(70))
    assert not d.observe(replace(NX, rcode=0), ctx(71))
    assert d.observe(NX, ctx(72))[0].client_ip is None
    assert not d.pending


def test_dnsbl_nx_only_when_expected() -> None:
    d = detector(dnsbl_zones=["bl.example.test"])
    q = ((b"10.2.0.192.bl.example.test", 1, 1),)
    d.observe(replace(Q, questions=q), ctx(1))
    assert not d.observe(replace(NX, questions=q), ctx(2))
    assert d.observe(replace(NX, questions=q), ctx(3))[0].client_ip is None
    bad = ((b"999.2.0.192.bl.example.test", 1, 1),)
    d.observe(replace(Q, questions=bad), ctx(4))
    assert d.observe(replace(NX, questions=bad), ctx(5))[0].client_ip == A


def test_high_requires_distinct_correlated_signals() -> None:
    d = detector(tunnel_threshold=2, trusted_domains=["example.test"])

    def hit(t: int, n: int, src: str = A, zone: bytes = b"cdn") -> list[str]:
        name = LONG + str(n).encode() + b"." + zone + b".example.test"
        msg = replace(Q, src=src, questions=((name, 16, 1),))
        return [a.rule_id for a in d.observe(msg, ctx(t))]

    assert not hit(0, 1) and not hit(1, 1)
    assert not hit(2, 2, B) and not hit(3, 2, A, b"other")
    assert hit(4, 2) == ["NET-DNS-004"]
    assert not hit(5, 3)
    assert not hit(65, 1)
    assert hit(66, 2) == ["NET-DNS-004"]
    assert "example.test" not in repr((d.pending, d.burst.seen))
