from pathlib import Path

import pytest
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet

from netguard.config import load_config
from netguard.detectors.arp import ArpDetector
from netguard.models import PacketContext
from samples.generate_samples import M1, M2, M3, A, B, fixtures


def reply(mac: str, dest: str = B) -> Packet:
    return Ether(src=mac, dst=M2) / ARP(op=2, psrc=A, pdst=dest, hwsrc=mac, hwdst=M2)


def test_change_and_mismatch() -> None:
    d = ArpDetector(load_config()["arp"])
    ctx = PacketContext(0, "demo")
    assert not d.process_packet(reply(M1), ctx)
    p = reply(M3)
    p.src = M1
    alerts = d.process_packet(p, ctx)
    assert {a.rule_id for a in alerts} == {"NET-ARP-001", "NET-ARP-003"}
    change = next(a for a in alerts if a.rule_id == "NET-ARP-001")
    assert change.previous_mac == M1 and change.observed_mac == M3
    assert change.severity == "HIGH"


@pytest.mark.parametrize("value", [f'"{M1}"', f'["{M1}", "{M2}"]'])
def test_whitelist_first_contact_and_failover(tmp_path: Path, value: str) -> None:
    path = tmp_path / "trusted.yaml"
    path.write_text(f'arp:\n  whitelist:\n    "{A}": {value}\n', encoding="utf-8")
    d = ArpDetector(load_config(path)["arp"])
    ctx = PacketContext(1, "demo")
    assert d.process_packet(reply(M3), ctx)[0].rule_id == "NET-ARP-001"
    assert not d.process_packet(reply(M1), ctx)
    if M2 in value:
        assert not d.process_packet(reply(M2), ctx)
    assert d.process_packet(reply(M3), ctx)[0].previous_mac in (M1, M2)
    assert d.table[A] != M3


def test_solicited_and_gratuitous() -> None:
    d = ArpDetector({**load_config()["arp"], "burst_threshold": 2})
    request, response = fixtures()["normal"][:2]
    for i in range(10):
        for p in (request, response):
            assert not d.process_packet(p, PacketContext(i / 100, "demo"))
    assert not d.process_packet(reply(M1, A), PacketContext(1, "demo"))
    assert not d.process_packet(reply(M1, A), PacketContext(2, "demo"))
    assert d.process_packet(reply(M1, A), PacketContext(2.1, "demo"))[0].rule_id == "NET-ARP-002"
    assert not d.process_packet(reply(M1, A), PacketContext(2.2, "demo"))
    d.expire(9)
    assert not d.requests and not d.burst.seen


def test_probe_zero_ip_not_learned() -> None:
    d = ArpDetector(load_config()["arp"])
    for mac in (M1, M2):
        assert not d.process_packet(
            Ether(src=mac, dst=M2) / ARP(op=1, psrc="0.0.0.0", pdst=A, hwsrc=mac),
            PacketContext(1, "demo"),
        )
    assert not d.table
