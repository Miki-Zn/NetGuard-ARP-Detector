"""Bounded incident grouping for the current run. Never render packet identifiers."""

from dataclasses import dataclass

from .models import SecurityAlert


@dataclass
class Incident:
    number: int
    rule: str
    severity: str
    first: str
    last: str
    role: str | None
    target_role: str | None
    binding: str | None
    message_type: str | None
    threshold: int | None
    seconds: float | None
    hits: int = 1


class Incidents:
    def __init__(self, capacity: int = 128) -> None:
        self.items: dict[tuple[str | None, ...], Incident] = {}
        self.capacity = capacity
        self.overflow = 0

    def add(
        self, event: SecurityAlert, role: str | None, target: str | None, binding: str | None
    ) -> int | None:
        key = (
            event.rule_id,
            event.src_ip,
            event.dst_ip,
            event.client_ip,
            event.server_id,
            event.observed_mac,
            event.message_type,
            binding,
        )
        group = self.items.get(key)
        if group:
            group.hits += 1
            group.first = min(group.first, event.timestamp)
            group.last = max(group.last, event.timestamp)
            return group.number
        if len(self.items) >= self.capacity:
            self.overflow += 1
            return None
        number = len(self.items) + 1
        self.items[key] = Incident(
            number,
            event.rule_id,
            event.severity.value,
            event.timestamp,
            event.timestamp,
            role,
            target,
            binding,
            event.message_type,
            event.threshold,
            event.window_seconds,
        )
        return number
