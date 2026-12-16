"""Deterministic event replay without packet libraries, files or network calls."""

from .detectors.base import BaseDetector
from .detectors.dns import DnsDetector, DnsMessage
from .detectors.scan import ScanDetector
from .models import PacketContext
from .outputs import Reporter


def simulate(active: list[BaseDetector], report: Reporter) -> None:
    client, resolver = "192.0.2.10", "192.0.2.53"

    def context() -> PacketContext:
        report.processed += 1
        return PacketContext(1797242400 + report.processed / 10, "synthetic-demo")

    for detector in active:
        if isinstance(detector, ScanDetector):
            for port in range(8000, 8015):
                for alert in detector.observe(client, "192.0.2.20", "TCP", port, context()):
                    report.send(alert)
        if isinstance(detector, DnsDetector):
            for i in range(20):
                question = ((b"missing.example.test", 1, 1),)
                request = DnsMessage(client, resolver, "UDP", 52000, 53, i, question)
                reply = DnsMessage(resolver, client, "UDP", 53, 52000, i, question, True, 3)
                for message in (request, reply):
                    for alert in detector.observe(message, context()):
                        report.send(alert)
            for i in range(12):
                name = f"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijk{i}.example.test"
                query = DnsMessage(client, resolver, "UDP", 52000, 53, i, ((name.encode(), 16, 1),))
                for alert in detector.observe(query, context()):
                    report.send(alert)


def simulate_incidents(active: list[BaseDetector], report: Reporter) -> None:
    """Fixed observations, independent of policy. Do not construct packets."""
    from .detectors.context import BindingDetector, DhcpDetector, EchoDetector

    def context() -> PacketContext:
        report.processed += 1
        return PacketContext(1797242400 + report.processed / 20, "synthetic-incidents")

    for detector in active:
        if isinstance(detector, DhcpDetector):
            for src, kind, servers in [
                ("192.0.2.1", 2, ["192.0.2.1"]),
                ("192.0.2.2", 5, ["192.0.2.2"]),
                ("192.0.2.2", 5, ["192.0.2.2"]),
                ("192.0.2.1", 6, []),
            ]:
                for alert in detector.observe(src, kind, servers, context()):
                    report.send(alert)
        elif isinstance(detector, EchoDetector):
            for _ in range(45):
                for alert in detector.observe("192.0.2.10", "192.0.2.20", context()):
                    report.send(alert)
        elif isinstance(detector, BindingDetector):
            for mac in ["02:00:00:00:00:20", "02:00:00:00:00:21"]:
                for alert in detector.observe("192.0.2.20", mac, context()):
                    report.send(alert)
