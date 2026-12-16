"""Transport fan-out across services and hosts."""

from ipaddress import ip_address, ip_network
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from scapy.packet import Packet

from ..models import PacketContext, SecurityAlert, Severity
from .base import BaseDetector, Window


class ScanDetector(BaseDetector):
    """Count distinct destination ports and hosts by protocol and source."""

    rules = {
        "NET-SCAN-001": ("VERTICAL_PORT_SCAN", Severity.MEDIUM),
        "NET-SCAN-002": ("HORIZONTAL_HOST_SCAN", Severity.MEDIUM),
    }

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.trusted = tuple(ip_network(value) for value in cfg.get("trusted_sources", ()))
        self.ports = Window(cfg["window_seconds"], cfg["unique_ports_threshold"])
        self.hosts = Window(cfg["window_seconds"], cfg["unique_hosts_threshold"])
        self.windows = (self.ports, self.hosts)

    def process_packet(self, packet: "Packet", ctx: PacketContext) -> list[SecurityAlert]:
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.inet6 import IPv6

        net = packet.getlayer(IP) or packet.getlayer(IPv6)
        if net is None:
            return []
        transport = net.payload
        if isinstance(transport, TCP):
            if int(transport.flags) & 0x17 != 0x02:
                return []
            proto = "TCP"
        elif isinstance(transport, UDP):
            proto = "UDP"
        else:
            return []
        return self.observe(str(net.src), str(net.dst), proto, int(transport.dport), ctx)

    def observe(
        self, src: str, dst: str, proto: str, port: int, ctx: PacketContext
    ) -> list[SecurityAlert]:
        if self.trusted:
            address = ip_address(src)
            if any(address in network for network in self.trusted):
                return []
        alerts = []
        if self.ports.hit((src, dst, proto), ctx.timestamp, port):
            alerts.append(
                self.alert(
                    ctx,
                    "NET-SCAN-001",
                    src,
                    f"{src} contacted {self.ports.threshold} distinct {proto} ports on {dst}",
                    dst_ip=dst,
                    protocol=proto,
                    count=self.ports.threshold,
                )
            )
        if self.hosts.hit((src, proto, port), ctx.timestamp, dst):
            alerts.append(
                self.alert(
                    ctx,
                    "NET-SCAN-002",
                    src,
                    f"{src} contacted {self.hosts.threshold} distinct hosts on {proto}/{port}",
                    dst_port=port,
                    protocol=proto,
                    count=self.hosts.threshold,
                )
            )
        return alerts
