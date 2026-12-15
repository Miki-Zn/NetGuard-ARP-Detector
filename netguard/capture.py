"""Read-only packet sources. No active probes or payload logging."""

import math
import struct
from collections.abc import Iterator
from pathlib import Path

from scapy.config import conf
from scapy.error import Scapy_Exception
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw
from scapy.utils import PcapReader

PARSE_ERRORS = (
    ValueError,
    TypeError,
    IndexError,
    AttributeError,
    OverflowError,
    struct.error,
    Scapy_Exception,
)


def _offline(path: Path) -> Iterator[Packet | None]:
    with PcapReader(str(path)) as reader:
        while True:
            try:
                yield reader.read_packet()
            except EOFError:
                return
            except PARSE_ERRORS:
                # A failed record read need not advance the stream.
                yield None
                return


def _live(interface: str) -> Iterator[Packet | None]:
    if not interface.strip():
        raise ValueError("An explicit interface name is required")
    try:
        listener = conf.L2listen(iface=interface, promisc=False)
    except (RuntimeError, Scapy_Exception, OSError, ValueError) as exc:
        if isinstance(exc, PermissionError) or any(
            t in str(exc).lower() for t in ("permission", "access denied", "not permitted")
        ):
            raise PermissionError("Capture permission denied") from exc
        raise RuntimeError(
            "Cannot open interface. Check its name and libpcap/Npcap availability."
        ) from exc
    try:
        while True:
            if listener.select([listener], remain=0.25):
                try:
                    frame = listener.recv()
                except PARSE_ERRORS:
                    yield None
                    continue
                if frame is not None:
                    yield frame
    finally:
        listener.close()


def packets(pcap: Path | None, interface: str | None) -> Iterator[Packet | None]:
    """Stream packets from exactly one source without accumulating the capture."""
    if pcap is not None and interface is None:
        yield from _offline(pcap)
    elif interface is not None and pcap is None:
        yield from _live(interface)
    else:
        raise ValueError("Select exactly one input")


def validate(packet: Packet) -> float:
    """Reject truncated or undecoded frames before updating detection state."""
    when = float(packet.time)
    if not math.isfinite(when) or isinstance(packet, Raw):
        raise ValueError("Invalid frame")
    if packet.original and packet.wirelen and packet.wirelen > len(packet.original):
        raise ValueError("Truncated frame")
    if isinstance(packet, Ether):
        expected = {0x800: IP, 0x806: ARP, 0x86DD: IPv6}.get(packet.type)
        if expected and not isinstance(packet.payload, expected):
            raise ValueError("Undecoded Ethernet payload")
    ip = packet.getlayer(IP)
    if ip is not None:
        if ip.version != 4 or (ip.ihl is not None and ip.ihl < 5):
            raise ValueError("Invalid IPv4 header")
        if ip.len is not None and (
            ip.len < 4 * (ip.ihl or 5) or (ip.original and ip.len > len(ip.original))
        ):
            raise ValueError("Invalid IPv4 length")
        if (
            not ip.frag
            and ip.proto in (6, 17)
            and not isinstance(ip.payload, TCP if ip.proto == 6 else UDP)
        ):
            raise ValueError("Invalid transport header")
    udp = packet.getlayer(UDP)
    if (
        udp
        and udp.len is not None
        and (udp.len < 8 or (udp.original and udp.len > len(udp.original)))
    ):
        raise ValueError("Invalid UDP length")
    return when
