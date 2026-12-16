"""Local event log and operator counters."""

import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import TextIO
from uuid import uuid4

from .incidents import Incidents
from .models import SecurityAlert, Severity
from .rotation import RotatingLog


@dataclass
class Reporter:
    stream: TextIO | RotatingLog
    counts: Counter[str] = field(default_factory=Counter)
    processed: int = 0
    errors: int = 0
    siem: TextIO | RotatingLog | None = None
    levels: Counter[Severity] = field(default_factory=Counter)

    profile: str = "default"
    devices: dict[str, dict[str, str]] = field(default_factory=dict)
    incidents: Incidents = field(default_factory=Incidents)
    run_id: str = field(default_factory=lambda: uuid4().hex)

    def send(self, alert: SecurityAlert) -> None:
        values = alert.as_dict()
        values.update(profile=self.profile, run_id=self.run_id)
        role, binding = alert.expected_role, alert.binding
        if entry := self.devices.get(alert.src_ip):
            role = entry["role"]
            binding = "ip_only"
            if alert.observed_mac:
                binding = "match" if entry["mac"] == alert.observed_mac.lower() else "conflict"
            values.update(expected_role=role, binding=binding)
        target = self.devices.get(alert.dst_ip or "", {}).get("role")
        if target:
            values.update(destination_role_hint=target)
        number = self.incidents.add(alert, role, target, binding)
        if number is not None:
            values["incident_id"] = number
        line = json.dumps(values, ensure_ascii=True, allow_nan=False) + "\n"
        self.stream.write(line)
        self.stream.flush()
        if self.siem is not None and alert.severity in (Severity.HIGH, Severity.CRITICAL):
            self.siem.write(line)
            self.siem.flush()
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
