"""Common detector API and bounded event-time windows."""

from abc import ABC, abstractmethod
from collections import Counter, OrderedDict
from collections.abc import Hashable
from typing import TYPE_CHECKING, TypedDict, Unpack

if TYPE_CHECKING:
    from scapy.packet import Packet

from ..models import PacketContext, SecurityAlert, Severity


class Window:
    """Track last sightings of distinct values or count individual events.

    Args:
        seconds: Width of the half-open lookback interval (now - seconds, now].
        threshold: Emit on upward crossings only.
        capacity: Upper bound on retained observations across all keys.
    """

    def __init__(self, seconds: float, threshold: int, capacity: int = 131072) -> None:
        self.seconds = seconds
        self.threshold = threshold
        self.capacity = capacity
        self.seen: OrderedDict[tuple[Hashable, Hashable], float] = OrderedDict()
        self.counts: Counter[Hashable] = Counter()
        self.clock = float("-inf")
        self.evictions = 0

    def _drop(self) -> None:
        (group, _), _time = self.seen.popitem(last=False)
        self.counts[group] -= 1
        if not self.counts[group]:
            del self.counts[group]

    def expire(self, now: float) -> None:
        self.clock = max(self.clock, now)
        while self.seen and next(iter(self.seen.values())) <= self.clock - self.seconds:
            self._drop()

    def hit(self, group: Hashable, now: float, value: Hashable | None = None) -> bool:
        self.expire(now)
        if now <= self.clock - self.seconds:
            return False
        key = (group, object() if value is None else value)
        if key in self.seen:
            self.seen.move_to_end(key)
            self.seen[key] = self.clock
            return False
        if len(self.seen) >= self.capacity:
            self._drop()
            self.evictions += 1
        self.seen[key] = self.clock
        self.counts[group] += 1
        return self.counts[group] == self.threshold


class Details(TypedDict, total=False):
    observed_mac: str
    previous_mac: str | None
    dst_ip: str
    dst_port: int
    protocol: str
    count: int
    metric: float
    client_ip: str | None
    window_seconds: float
    threshold: int
    server_id: str | None
    message_type: str
    expected_role: str
    binding: str


class BaseDetector(ABC):
    rules: dict[str, tuple[str, Severity]]
    windows: tuple[Window, ...] = ()

    def expire(self, now: float) -> None:
        for window in self.windows:
            window.expire(now)

    def alert(
        self, ctx: PacketContext, rule: str, src: str, summary: str, **fields: Unpack[Details]
    ) -> SecurityAlert:
        name, severity = self.rules[rule]
        return SecurityAlert(
            ctx.iso(), rule, name, severity, src, ctx.interface_or_file, summary, **fields
        )

    @abstractmethod
    def process_packet(self, packet: "Packet", ctx: PacketContext) -> list[SecurityAlert]:
        """Return alerts for a single observed packet."""
