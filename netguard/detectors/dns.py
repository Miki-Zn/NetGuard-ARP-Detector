"""DNS indicators without persisting query names."""

from collections import Counter
from math import log2
from typing import Any

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet

from ..models import PacketContext, SecurityAlert, Severity
from .base import BaseDetector, Window


def shannon_entropy(label: bytes) -> float:
    """Measure byte distribution in a single DNS label.

    Args:
        label: Bytes in the label, excluding the dot separator.

    Returns:
        Shannon entropy in bits per symbol, or zero for an empty label.
    """
    if not label:
        return 0.0
    return sum((n / len(label)) * log2(len(label) / n) for n in Counter(label).values())


class DnsDetector(BaseDetector):
    """Check selected DNS question types and aggregate error replies."""

    rules = {
        "NET-DNS-001": ("DNS_LONG_LABEL", Severity.LOW),
        "NET-DNS-002": ("DNS_HIGH_ENTROPY", Severity.MEDIUM),
        "NET-DNS-003": ("DNS_NXDOMAIN_BURST", Severity.MEDIUM),
    }

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.limit = cfg["max_label_length"]
        self.entropy = cfg["entropy_threshold"]
        self.nx = Window(60, cfg["nxdomain_threshold"])
        self.windows = (self.nx,)

    def process_packet(self, packet: Packet, ctx: PacketContext) -> list[SecurityAlert]:
        dns = packet.getlayer(DNS)
        net = packet.getlayer(IP) or packet.getlayer(IPv6)
        if dns is None or net is None or dns.opcode != 0:
            return []
        src = str(net.src)
        if dns.qr:
            if dns.rcode == 3 and self.nx.hit(src, ctx.timestamp):
                return [
                    self.alert(
                        ctx,
                        "NET-DNS-003",
                        src,
                        f"{self.nx.threshold} NXDOMAIN replies from {src} in 60 seconds",
                        count=self.nx.threshold,
                    )
                ]
            return []
        longest, peak = 0, 0.0
        for question in dns.qd or ():
            if not isinstance(question, DNSQR):
                raise ValueError("Malformed DNS question")
            if question.qtype not in (1, 28, 16, 10):
                continue
            for label in question.qname.rstrip(b".").split(b"."):
                longest = max(longest, len(label))
                peak = max(peak, shannon_entropy(label))
        alerts = []
        if longest > self.limit:
            alerts.append(
                self.alert(
                    ctx, "NET-DNS-001", src, f"DNS label length {longest} bytes", metric=longest
                )
            )
        if peak > self.entropy:
            alerts.append(
                self.alert(
                    ctx,
                    "NET-DNS-002",
                    src,
                    f"DNS label entropy {peak:.3f} bits/symbol",
                    metric=round(peak, 4),
                )
            )
        return alerts
