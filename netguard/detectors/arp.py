"""ARP state and reply validation."""

from collections import OrderedDict
from typing import Any

from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet

from ..models import PacketContext, SecurityAlert, Severity
from .base import BaseDetector, Window


class ArpDetector(BaseDetector):
    """Compare sender claims with trusted bindings and recent requests."""

    rules = {
        "NET-ARP-001": ("ARP_SPOOFING_DETECTED", Severity.HIGH),
        "NET-ARP-002": ("ARP_REPLY_BURST", Severity.MEDIUM),
        "NET-ARP-003": ("ARP_SOURCE_MISMATCH", Severity.HIGH),
    }

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.trusted = cfg["whitelist"]
        self.table: OrderedDict[str, str] = OrderedDict()
        self.requests: OrderedDict[tuple[str, str], float] = OrderedDict()
        self.burst = Window(1, cfg["burst_threshold"])
        self.windows = (self.burst,)

    def expire(self, now: float) -> None:
        super().expire(now)
        while self.requests and next(iter(self.requests.values())) <= now - 3:
            self.requests.popitem(last=False)

    def process_packet(self, packet: Packet, ctx: PacketContext) -> list[SecurityAlert]:
        a = packet.getlayer(ARP)
        if a is None or a.op not in (1, 2) or a.hwtype != 1 or a.ptype != 0x0800:
            return []
        if a.hwlen not in (None, 6) or a.plen not in (None, 4):
            raise ValueError("Malformed ARP address fields")
        self.expire(ctx.timestamp)
        ip, dst, mac = str(a.psrc), str(a.pdst), str(a.hwsrc).lower()
        alerts = []
        eth = packet.getlayer(Ether)
        if eth is not None and eth.src and eth.src.lower() != mac:
            alerts.append(
                self.alert(
                    ctx,
                    "NET-ARP-003",
                    ip,
                    f"Ethernet source {eth.src} differs from ARP sender {mac}",
                    observed_mac=mac,
                )
            )
        if ip != "0.0.0.0":
            trusted = self.trusted.get(ip)
            previous = self.table.get(ip)
            if trusted and mac not in trusted:
                alerts.append(
                    self.alert(
                        ctx,
                        "NET-ARP-001",
                        ip,
                        f"Unexpected MAC {mac} for trusted IP {ip}",
                        observed_mac=mac,
                        previous_mac=previous,
                    )
                )
            else:
                if not trusted and previous and previous != mac:
                    alerts.append(
                        self.alert(
                            ctx,
                            "NET-ARP-001",
                            ip,
                            f"MAC address changed for {ip} from {previous} to {mac}",
                            observed_mac=mac,
                            previous_mac=previous,
                        )
                    )
                self.table[ip] = mac
                self.table.move_to_end(ip)
                if len(self.table) > 65536:
                    self.table.popitem(last=False)
        if a.op == 1:
            self.requests[ip, dst] = ctx.timestamp
            self.requests.move_to_end((ip, dst))
            if len(self.requests) > 65536:
                self.requests.popitem(last=False)
        elif ip == dst or self.requests.pop((dst, ip), None) is None:
            if self.burst.hit(mac, ctx.timestamp):
                alerts.append(
                    self.alert(
                        ctx,
                        "NET-ARP-002",
                        ip,
                        "Unsolicited ARP reply burst in one second",
                        observed_mac=mac,
                        count=self.burst.threshold,
                    )
                )
        return alerts
