"""DNS indicators without persisting query names."""

import re
from collections import Counter, OrderedDict
from dataclasses import dataclass
from hashlib import blake2s
from math import log2
from os import urandom
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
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


@dataclass(frozen=True, slots=True)
class DnsMessage:
    src: str
    dst: str
    protocol: str
    sport: int
    dport: int
    transaction: int
    questions: tuple[tuple[bytes, int, int], ...]
    reply: bool = False
    rcode: int = 0


class DnsDetector(BaseDetector):
    """Check selected DNS question types and aggregate error replies."""

    rules = {
        "NET-DNS-001": ("DNS_LONG_LABEL", Severity.LOW),
        "NET-DNS-002": ("DNS_HIGH_ENTROPY", Severity.MEDIUM),
        "NET-DNS-003": ("DNS_NXDOMAIN_BURST", Severity.MEDIUM),
        "NET-DNS-004": ("DNS_POSSIBLE_TUNNEL", Severity.HIGH),
    }

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.limit = cfg["max_label_length"]
        self.entropy = cfg["entropy_threshold"]
        self.nx = Window(60, cfg["nxdomain_threshold"])
        self.burst = Window(60, cfg.get("tunnel_threshold", 12))
        self.windows = (self.nx, self.burst)
        self.trusted = {s.encode("ascii") for s in cfg.get("trusted_domains", ())}
        self.cloud = {s.encode("ascii") for s in cfg.get("cloud_domains", ())}
        self.dnsbl = {s.encode("ascii") for s in cfg.get("dnsbl_zones", ())}
        self.secret = urandom(16)
        # Keep the monotonic expiry clock separate from the observed query time.
        self.pending: OrderedDict[bytes, tuple[float, float]] = OrderedDict()

    def _digest(self, data: bytes) -> bytes:
        return blake2s(data, key=self.secret, digest_size=16).digest()

    def expire(self, now: float) -> None:
        super().expire(now)
        while self.pending and next(iter(self.pending.values()))[0] <= self.nx.clock - 10:
            self.pending.popitem(last=False)

    def _match(self, msg: DnsMessage, now: float) -> bool:
        if not msg.questions or msg.protocol not in ("UDP", "TCP") or now <= self.nx.clock - 10:
            return False
        endpoints = ((msg.src, msg.sport), (msg.dst, msg.dport))
        if msg.reply:
            endpoints = endpoints[::-1]
        questions = tuple((n.lower().removesuffix(b"."), t, c) for n, t, c in msg.questions)
        key = self._digest(repr((msg.protocol, endpoints, msg.transaction, questions)).encode())
        if msg.reply:
            entry = self.pending.pop(key, None)
            return entry is not None and 0 <= now - entry[1] < 10
        self.pending[key] = (self.nx.clock, now)
        self.pending.move_to_end(key)
        if len(self.pending) > 65536:
            self.pending.popitem(last=False)
        return False

    def _blocklist(self, name: bytes, kind: int, qclass: int) -> bool:
        if not self.dnsbl or kind not in (1, 16) or qclass != 1:
            return False
        parts = name.lower().removesuffix(b".").split(b".")
        if b".".join(parts[1:]) in self.dnsbl and re.fullmatch(b"[a-f0-9]{32}", parts[0]):
            return True
        return b".".join(parts[4:]) in self.dnsbl and all(
            1 <= len(p) <= 3 and p.isdigit() and int(p) <= 255 for p in parts[:4]
        )

    def _expected(self, name: bytes, kind: int, qclass: int) -> bool:
        host, _, zone = name.partition(b".")
        if self.trusted:
            labels = name.split(b".")
            if any(b".".join(labels[i:]) in self.trusted for i in range(len(labels))):
                return True
        if qclass == 1 and kind in (1, 28) and zone in self.cloud:
            return bool(re.fullmatch(b"[a-f0-9]{32}(?:[a-f0-9]{8})?", host))
        return self._blocklist(name, kind, qclass)

    def process_packet(self, packet: "Packet", ctx: PacketContext) -> list[SecurityAlert]:
        from scapy.layers.dns import DNS, DNSQR
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.inet6 import IPv6

        dns = packet.getlayer(DNS)
        net = packet.getlayer(IP) or packet.getlayer(IPv6)
        if dns is None or net is None or dns.opcode != 0:
            return []
        transport = dns.underlayer
        proto = "UDP" if isinstance(transport, UDP) else "TCP" if isinstance(transport, TCP) else ""
        questions = []
        for q in dns.qd or ():
            if not isinstance(q, DNSQR):
                raise ValueError("Malformed DNS question")
            questions.append((bytes(q.qname), int(q.qtype), int(q.qclass)))
        return self.observe(
            DnsMessage(
                str(net.src),
                str(net.dst),
                proto,
                int(transport.sport) if proto else 0,
                int(transport.dport) if proto else 0,
                int(dns.id),
                tuple(questions),
                bool(dns.qr),
                int(dns.rcode),
            ),
            ctx,
        )

    def observe(self, msg: DnsMessage, ctx: PacketContext) -> list[SecurityAlert]:
        self.expire(ctx.timestamp)
        src = msg.src
        matched = self._match(msg, ctx.timestamp)
        if msg.reply:
            if matched and all(self._blocklist(*q) for q in msg.questions):
                return []
            client = msg.dst if matched else None
            if msg.rcode == 3 and self.nx.hit((src, client), ctx.timestamp):
                target = f" for client {client}" if client else " (client unconfirmed)"
                return [
                    self.alert(
                        ctx,
                        "NET-DNS-003",
                        src,
                        f"{self.nx.threshold} NXDOMAIN replies from {src}{target} in 60 seconds",
                        count=self.nx.threshold,
                        client_ip=client,
                    )
                ]
            return []
        longest, peak = 0, 0.0
        sustained = False
        for raw, kind, qclass in msg.questions:
            if kind not in (1, 28, 16, 10):
                continue
            name = raw.lower().removesuffix(b".")
            host, _, zone = name.partition(b".")
            if zone and len(host) > self.limit and shannon_entropy(host) > self.entropy:
                if self.burst.hit((src, self._digest(zone)), ctx.timestamp, self._digest(host)):
                    sustained = True
            if self._expected(name, kind, qclass):
                continue
            for label in name.split(b"."):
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
        if sustained:
            alerts.append(
                self.alert(
                    ctx,
                    "NET-DNS-004",
                    src,
                    f"{self.burst.threshold} distinct long high-entropy labels under one suffix "
                    "in 60 seconds; possible DNS tunnel",
                    count=self.burst.threshold,
                )
            )
        return alerts
