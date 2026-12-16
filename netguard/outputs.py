"""Append-only event log and operator counters."""

import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import TextIO

from .models import SecurityAlert, Severity


@dataclass
class Reporter:
    stream: TextIO
    counts: Counter[str] = field(default_factory=Counter)
    processed: int = 0
    errors: int = 0
    siem: TextIO | None = None
    levels: Counter[Severity] = field(default_factory=Counter)

    def send(self, alert: SecurityAlert) -> None:
        line = json.dumps(alert.as_dict(), ensure_ascii=True, allow_nan=False)
        print(line, file=self.stream, flush=True)
        if self.siem is not None and alert.severity in (Severity.HIGH, Severity.CRITICAL):
            print(line, file=self.siem, flush=True)
        self.levels[alert.severity] += 1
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
