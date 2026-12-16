"""Passive monitor command line."""

import argparse
import sys
from collections import Counter
from collections.abc import Sequence
from contextlib import ExitStack, closing
from importlib.util import find_spec
from pathlib import Path
from time import perf_counter

from . import __version__
from .config import PROFILES, Config, load_config
from .dashboard import render_dashboard
from .detectors.base import BaseDetector
from .detectors.context import BindingDetector, DhcpDetector, EchoDetector
from .detectors.dns import DnsDetector
from .detectors.scan import ScanDetector
from .models import PacketContext
from .outputs import Reporter
from .rotation import RotatingLog, archive, check_archive, check_regular


def arguments(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="netguard", description="Passive packet anomaly monitor")
    parser.add_argument("--version", action="version", version=__version__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--demo", action="store_true", help="Synthetic DNS and scan events only, no capture driver"
    )
    group.add_argument(
        "--demo-incidents",
        action="store_true",
        help="Synthetic DHCP, echo and inventory events, no capture driver",
    )
    parser.add_argument(
        "--profile",
        choices=PROFILES,
        default="default",
        help="Segment policy before YAML overrides",
    )
    group.add_argument("--pcap", type=Path, help="Read a local capture file")
    group.add_argument("--interface", help="Listen on an explicitly named interface until Ctrl+C")
    parser.add_argument("--config", type=Path, help="Partial YAML overrides")
    parser.add_argument("--siem", type=Path, help="Append HIGH/CRITICAL to a local JSONL file")
    parser.add_argument("--dashboard", type=Path, help="Create a new offline HTML summary")
    parser.add_argument("--output", type=Path, default=None, help="Append JSONL here")
    args = parser.parse_args(argv)
    if args.output is None:
        args.output = Path("synthetic-incidents.jsonl" if args.demo_incidents else "alerts.jsonl")
    return args


def detectors(cfg: Config, demo: bool = False) -> list[BaseDetector]:
    classes: dict[str, type[BaseDetector]] = {}
    if not demo:
        from .detectors.arp import ArpDetector

        classes["arp"] = ArpDetector
    classes.update(
        scan=ScanDetector,
        dns=DnsDetector,
        dhcp=DhcpDetector,
        icmp=EchoDetector,
        inventory=BindingDetector,
    )
    return [cls(cfg[key]) for key, cls in classes.items() if cfg[key]["enabled"]]


def run(args: argparse.Namespace) -> int:
    for source in (args.pcap, args.config):
        if source is not None:
            if not source.is_file():
                raise ValueError(f"File not found or not a regular file: {str(source)!r}")
    paths = [p for p in (args.pcap, args.config) if p is not None]
    for path in (args.output, args.siem, args.dashboard):
        if path is None:
            continue
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError("Expected a regular output file, not a link or device")
        for other in paths:
            if path.resolve() == other.resolve() or (
                path.exists() and other.exists() and path.samefile(other)
            ):
                raise ValueError("Outputs must differ from inputs and each other")
        paths.append(path)
    if args.dashboard and (args.dashboard.exists() or args.dashboard.suffix.lower() != ".html"):
        raise ValueError("Choose a new .html file for the dashboard")
    for destination in (args.output, args.siem):
        if destination is None:
            continue
        check_regular(destination)
        check_archive(destination)
        reserved = archive(destination).resolve()
        if any(f.resolve().is_relative_to(reserved) for f in paths):
            raise ValueError("Inputs and outputs cannot use rotation directories")
    demo = args.demo or args.demo_incidents
    if not demo and find_spec("scapy") is None:
        raise RuntimeError("Scapy is missing. Use --demo for synthetic events.")
    cfg = load_config(args.config, args.profile)
    active = detectors(cfg, demo)
    started = perf_counter()
    with ExitStack() as stack:
        out = stack.enter_context(closing(RotatingLog(args.output, **cfg["logging"])))
        siem = (
            stack.enter_context(closing(RotatingLog(args.siem, **cfg["logging"])))
            if args.siem
            else None
        )
        devices = cfg["inventory"]["devices"] if cfg["inventory"]["enabled"] else {}
        report = Reporter(
            out,
            Counter({rule: 0 for d in active for rule in d.rules}),
            siem=siem,
            devices=devices,
            profile=args.profile,
        )
        try:
            if args.demo_incidents:
                from .demo import simulate_incidents

                simulate_incidents(active, report)
            elif args.demo:
                from .demo import simulate

                simulate(active, report)
            else:
                _read_packets(args, active, report)
        except KeyboardInterrupt:
            print("Interrupted.")
        finally:
            report.summary(
                perf_counter() - started, sum(w.evictions for d in active for w in d.windows)
            )
        if args.dashboard:
            with args.dashboard.open("x", encoding="utf-8") as dashboard:
                dashboard.write(render_dashboard(report, synthetic=demo))
    return 0


def _read_packets(args: argparse.Namespace, active: list[BaseDetector], report: Reporter) -> None:
    from . import capture

    source_name = args.pcap.name if args.pcap else args.interface
    try:
        with closing(capture.packets(args.pcap, args.interface)) as frames:
            for packet in frames:
                report.processed += 1
                if packet is None:
                    report.malformed()
                    continue
                try:
                    ctx = PacketContext(capture.validate(packet), source_name)
                    ctx.iso()
                    alerts = []
                    for detector in active:
                        detector.expire(ctx.timestamp)
                        alerts.extend(detector.process_packet(packet, ctx))
                except (*capture.PARSE_ERRORS, OSError, KeyError, RecursionError):
                    report.malformed()
                    continue
                for alert in alerts:
                    report.send(alert)
    except (*capture.PARSE_ERRORS, EOFError) as exc:
        raise ValueError("Invalid or unsupported capture") from exc


def main(argv: Sequence[str] | None = None) -> int:
    args = arguments(argv)
    try:
        return run(args)
    except PermissionError as exc:
        if args.interface and exc.filename is None:
            print(
                "Capture permission denied. Ask your administrator for CAP_NET_RAW on Linux or approved sudo access for this tool. Check Npcap permissions on Windows. Offline --pcap requires no capture rights.",
                file=sys.stderr,
            )
        else:
            print("Permission denied. Check input and output file permissions.", file=sys.stderr)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
