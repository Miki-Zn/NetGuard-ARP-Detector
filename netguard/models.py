"""Stable JSONL schema and event time."""

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True, slots=True)
class PacketContext:
    timestamp: float
    interface_or_file: str

    def iso(self) -> str:
        return (
            datetime.fromtimestamp(self.timestamp, UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )


@dataclass(frozen=True, slots=True)
class SecurityAlert:
    timestamp: str
    rule_id: str
    rule_name: str
    severity: Severity
    src_ip: str
    interface_or_file: str
    summary: str
    previous_mac: str | None = None
    observed_mac: str | None = None
    dst_ip: str | None = None
    protocol: str | None = None
    dst_port: int | None = None
    count: int | None = None
    metric: float | None = None
    client_ip: str | None = None

    window_seconds: float | None = None
    threshold: int | None = None
    server_id: str | None = None
    message_type: str | None = None
    expected_role: str | None = None
    binding: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {key: value for key, value in asdict(self).items() if value is not None}
