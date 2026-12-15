"""Passive monitor command line."""

import argparse
import sys
from collections import Counter
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from time import perf_counter

from . import __version__, capture
from .config import Config, load_config
from .detectors.arp import ArpDetector
from .detectors.base import BaseDetector
from .detectors.dns import DnsDetector
from .detectors.scan import ScanDetector
from .models import PacketContext
from .outputs import Reporter


def arguments(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="netguard", description="Passive packet anomaly monitor")
    parser.add_argument("--version", action="version", version=__version__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--pcap", type=Path, help="Read a local capture file")
    group.add_argument("--interface", help="Listen on an explicitly named interface until Ctrl+C")
    parser.add_argument("--config", type=Path, help="Partial YAML overrides")
    parser.add_argument(
        "--output", type=Path, default=Path("alerts.jsonl"), help="Append JSONL here"
    )
    return parser.parse_args(argv)


def detectors(cfg: Config) -> list[BaseDetector]:
    return [
        cls(cfg[key])
        for key, cls in (("arp", ArpDetector), ("scan", ScanDetector), ("dns", DnsDetector))
        if cfg[key]["enabled"]
    ]


def run(args: argparse.Namespace) -> int:
    for source in (args.pcap, args.config):
        if source is not None:
            if not source.is_file():
                raise ValueError(f"File not found or not a regular file: {str(source)!r}")
            if args.output.exists() and source.samefile(args.output):
                raise ValueError("Output must differ from each input file")
    if args.output.is_symlink() or (args.output.exists() and not args.output.is_file()):
        raise ValueError("Expected a regular output file, not a link or device")
    active = detectors(load_config(args.config))
    source_name = args.pcap.name if args.pcap else args.interface
    started = perf_counter()
    with args.output.open("a", encoding="utf-8", newline="\n") as out:
        report = Reporter(out, Counter({rule: 0 for d in active for rule in d.rules}))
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
        except KeyboardInterrupt:
            print("Interrupted.")
        except (*capture.PARSE_ERRORS, EOFError) as exc:
            raise ValueError("Invalid or unsupported capture") from exc
        finally:
            report.summary(
                perf_counter() - started, sum(w.evictions for d in active for w in d.windows)
            )
    return 0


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
