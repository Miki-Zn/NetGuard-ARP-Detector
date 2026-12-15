"""Write deterministic PCAP fixtures locally. No sockets or real captures."""

from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet
from scapy.utils import wrpcap

A, B = "192.0.2.1", "192.0.2.2"
M1, M2, M3 = ("02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03")
START = 1797242400


def fixtures() -> dict[str, list[Packet]]:
    """Build small examples using documentation addresses and reserved names."""
    link = Ether(src=M1, dst=M2)
    flow = link / IP(src=A, dst=B)
    request = Ether(src=M2, dst=M1) / ARP(op=1, psrc=B, pdst=A, hwsrc=M2, hwdst=M1)
    reply = link / ARP(op=2, psrc=A, pdst=B, hwsrc=M1, hwdst=M2)
    changed = Ether(src=M3, dst=M2) / ARP(op=2, psrc=A, pdst=B, hwsrc=M3, hwdst=M2)
    query = flow / UDP(sport=53000, dport=53)
    ordinary = [
        request,
        reply,
        flow / TCP(sport=54000, dport=443, flags="S"),
        query / DNS(qd=DNSQR(qname="app.example.test")),
    ]
    arp = [request, reply, changed, link / changed[ARP]] + [changed.copy() for _ in range(8)]
    vertical = [flow / TCP(sport=54000, dport=port, flags="S") for port in range(8000, 8015)]
    horizontal = [
        link / IP(src=A, dst=f"198.51.100.{idx}") / UDP(sport=54000, dport=123)
        for idx in range(1, 11)
    ]
    response = Ether(src=M2, dst=M1) / IP(src=B, dst=A) / UDP(sport=53, dport=53000)
    dns = [
        query
        / DNS(
            qd=DNSQR(
                qname="abcdefghijklmnopqrstuvwxyz0123456789abcdefghijk.example.test", qtype="TXT"
            )
        )
    ]
    dns += [
        response / DNS(id=idx, qr=1, rcode=3, qd=DNSQR(qname="missing.example.test"))
        for idx in range(20)
    ]
    return {
        "normal": ordinary,
        "arp": arp,
        "scan": vertical + horizontal,
        "dns": dns,
        "demo": ordinary + arp + vertical + horizontal + dns,
    }


def generate(folder: Path) -> None:
    """Write only fixed, named samples. Refuse to overwrite unknown files."""
    folder.mkdir(parents=True, exist_ok=True)
    for name, frames in fixtures().items():
        path = folder / f"{name}.pcap"
        for index, frame in enumerate(frames):
            frame.time = START + index / 32
        if path.exists() or path.is_symlink():
            print(f"Skipped existing {path.name}")
            continue
        with path.open("xb") as stream:
            wrpcap(stream, frames)
        print(f"{path.name}: {len(frames)} packets")


if __name__ == "__main__":
    generate(Path(__file__).resolve().parent)
