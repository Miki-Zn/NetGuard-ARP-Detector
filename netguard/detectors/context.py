"""Passive IPv4 observations. Packet imports stay outside the event-only demo."""

from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Any

from ..models import PacketContext, SecurityAlert, Severity
from .base import BaseDetector, Window

if TYPE_CHECKING:
    from scapy.packet import Packet


class DhcpDetector(BaseDetector):
    rules = {
        "NET-DHCP-001": ("UNLISTED_DHCP_SERVER", Severity.HIGH),
        "NET-DHCP-002": ("INVALID_DHCP_SERVER_ID", Severity.MEDIUM),
    }
    names = {2: "OFFER", 5: "ACK", 6: "NAK"}

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.trusted = cfg["trusted_servers"]

    def observe(
        self, src: str, kind: int, servers: list[str], ctx: PacketContext
    ) -> list[SecurityAlert]:
        if kind not in self.names:
            return []
        name = self.names[kind]
        server = None
        if len(servers) == 1:
            try:
                addr = IPv4Address(servers[0])
                if not (addr.is_unspecified or addr.is_multicast or int(addr) == 0xFFFFFFFF):
                    server = str(addr)
            except ValueError:
                pass
        if server is None:
            return [
                self.alert(
                    ctx,
                    "NET-DHCP-002",
                    src,
                    f"DHCP {name}: missing, invalid or repeated server ID",
                    protocol="DHCP",
                    message_type=name,
                )
            ]
        if self.trusted and server not in self.trusted:
            return [
                self.alert(
                    ctx,
                    "NET-DHCP-001",
                    src,
                    f"DHCP {name}: server ID outside the configured set",
                    protocol="DHCP",
                    message_type=name,
                    server_id=server,
                )
            ]
        return []

    def process_packet(self, packet: "Packet", ctx: PacketContext) -> list[SecurityAlert]:
        from scapy.layers.inet import IP, UDP

        ip = packet.getlayer(IP)
        if ip is None or ip.frag or int(ip.flags) & 1 or not isinstance(ip.payload, UDP):
            return []
        udp = ip.payload
        if udp.sport != 67 or udp.dport not in (67, 68):
            return []
        # Read only BOOTREPLY and the DHCP options needed for this decision.
        data = bytes(udp.payload)
        if udp.len is not None:
            data = data[: max(0, udp.len - 8)]
        if len(data) < 240 or data[0] != 2 or data[236:240] != b"\x63\x82\x53\x63":
            return []
        kinds: list[int] = []
        servers: list[str] = []
        pos = 240
        while pos < len(data):
            tag = data[pos]
            pos += 1
            if tag == 255:
                break
            if tag == 0:
                continue
            if pos >= len(data) or pos + 1 + data[pos] > len(data):
                raise ValueError("Truncated DHCP option")
            length = data[pos]
            pos += 1
            if tag == 53:
                if length != 1:
                    raise ValueError("Invalid DHCP message type")
                kinds.append(data[pos])
            elif tag == 54:
                servers.append(str(IPv4Address(data[pos : pos + 4])) if length == 4 else "")
            elif tag == 52:
                # A server ID could be in an overloaded field. Avoid a false missing-ID signal.
                return []
            pos += length
        if len(kinds) != 1:
            return []
        return self.observe(str(ip.src), kinds[0], servers, ctx)


class EchoDetector(BaseDetector):
    rules = {"NET-ICMP-001": ("ECHO_REQUEST_BURST", Severity.MEDIUM)}

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.burst = Window(cfg["window_seconds"], cfg["threshold"])
        self.windows = (self.burst,)

    def observe(self, src: str, dst: str, ctx: PacketContext) -> list[SecurityAlert]:
        pair = (src, dst)
        if not self.burst.hit(pair, ctx.timestamp):
            return []
        return [
            self.alert(
                ctx,
                "NET-ICMP-001",
                src,
                "Repeated echo requests for one destination",
                protocol="ICMP",
                dst_ip=dst,
                count=self.burst.counts[pair],
                window_seconds=self.burst.seconds,
                threshold=self.burst.threshold,
            )
        ]

    def process_packet(self, packet: "Packet", ctx: PacketContext) -> list[SecurityAlert]:
        from scapy.layers.inet import ICMP, IP

        ip = packet.getlayer(IP)
        if (
            ip is None
            or ip.frag
            or int(ip.flags) & 1
            or not isinstance(ip.payload, ICMP)
            or ip.payload.type != 8
            or ip.payload.code != 0
        ):
            return []
        return self.observe(str(ip.src), str(ip.dst), ctx)


class BindingDetector(BaseDetector):
    rules = {"NET-ASSET-001": ("STATIC_BINDING_CONFLICT", Severity.HIGH)}

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.devices = cfg["devices"]

    def observe(self, src: str, mac: str, ctx: PacketContext) -> list[SecurityAlert]:
        record = self.devices.get(src)
        if not record or record["mac"] == mac.lower() or src == "0.0.0.0":
            return []
        return [
            self.alert(
                ctx,
                "NET-ASSET-001",
                src,
                "ARP sender differs from the static inventory",
                protocol="ARP",
                observed_mac=mac.lower(),
                expected_role=record["role"],
                binding="conflict",
            )
        ]

    def process_packet(self, packet: "Packet", ctx: PacketContext) -> list[SecurityAlert]:
        from scapy.layers.l2 import ARP

        a = packet.getlayer(ARP)
        if (
            a is None
            or a.op not in (1, 2)
            or a.hwtype != 1
            or a.ptype != 0x0800
            or a.hwlen not in (None, 6)
            or a.plen not in (None, 4)
        ):
            return []
        return self.observe(str(a.psrc), str(a.hwsrc), ctx)
