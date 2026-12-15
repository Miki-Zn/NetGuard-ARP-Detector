"""Append-only event log and operator counters."""

import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import TextIO

from .models import SecurityAlert


@dataclass
class Reporter:
    stream: TextIO
    counts: Counter[str] = field(default_factory=Counter)
    processed: int = 0
    errors: int = 0

    def send(self, alert: SecurityAlert) -> None:
        print(
            json.dumps(alert.as_dict(), ensure_ascii=True, allow_nan=False),
            file=self.stream,
            flush=True,
        )
        self.counts[alert.rule_id] += 1
        print(f"{alert.timestamp} [{alert.severity}] {alert.rule_id} {alert.summary}", flush=True)

    def malformed(self) -> None:
        self.errors += 1
        if self.errors <= 3 or self.errors % 1000 == 0:
            print(
                f"Skipped malformed frame #{self.processed} (errors={self.errors})", file=sys.stderr
            )

    def summary(self, elapsed: float, evictions: int) -> None:
        print(
            f"Packets: {self.processed} | Errors: {self.errors} | Alerts: {self.counts.total()} | Analysis: {elapsed:.3f}s | Window evictions: {evictions}"
        )
        for rule, count in sorted(self.counts.items()):
            print(f"{rule}: {count}")
