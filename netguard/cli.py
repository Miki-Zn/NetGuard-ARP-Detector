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
from .config import Config, load_config
from .dashboard import render_dashboard
from .detectors.base import BaseDetector
from .detectors.dns import DnsDetector
from .detectors.scan import ScanDetector
from .models import PacketContext
from .outputs import Reporter


def arguments(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="netguard", description="Passive packet anomaly monitor")
    parser.add_argument("--version", action="version", version=__version__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--demo", action="store_true", help="Synthetic DNS and scan events only, no capture driver"
    )
    group.add_argument("--pcap", type=Path, help="Read a local capture file")
    group.add_argument("--interface", help="Listen on an explicitly named interface until Ctrl+C")
    parser.add_argument("--config", type=Path, help="Partial YAML overrides")
    parser.add_argument("--siem", type=Path, help="Append HIGH/CRITICAL to a local JSONL file")
    parser.add_argument("--dashboard", type=Path, help="Create a new offline HTML summary")
    parser.add_argument(
        "--output", type=Path, default=Path("alerts.jsonl"), help="Append JSONL here"
    )
    return parser.parse_args(argv)


def detectors(cfg: Config, demo: bool = False) -> list[BaseDetector]:
    classes: dict[str, type[BaseDetector]] = {}
    if not demo:
        from .detectors.arp import ArpDetector

        classes["arp"] = ArpDetector
    classes.update(scan=ScanDetector, dns=DnsDetector)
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
    if not args.demo and find_spec("scapy") is None:
        raise RuntimeError("Scapy is missing. Use --demo for synthetic events.")
    active = detectors(load_config(args.config), args.demo)
    started = perf_counter()
    with ExitStack() as stack:
        out = stack.enter_context(args.output.open("a", encoding="utf-8", newline="\n"))
        siem = (
            stack.enter_context(args.siem.open("a", encoding="utf-8", newline="\n"))
            if args.siem
            else None
        )
        report = Reporter(out, Counter({rule: 0 for d in active for rule in d.rules}), siem=siem)
        try:
            if args.demo:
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
                dashboard.write(render_dashboard(report, synthetic=args.demo))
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
