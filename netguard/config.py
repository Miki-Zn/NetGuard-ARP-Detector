"""Strict YAML overrides. No executable tags or implicit fallback on typos."""

import math
import re
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

import yaml

Config = dict[str, dict[str, Any]]
DEFAULT = Path(__file__).parent / "defaults" / "default.yaml"
SOURCE = Path(__file__).parent.parent / "config" / "default.yaml"


def _read(path: Path) -> dict[str, Any]:
    with path.open("rb") as stream:
        raw = stream.read(262145)
    if len(raw) > 262144:
        raise ValueError("Configuration exceeds 256 KiB")
    try:
        if any(isinstance(t, yaml.tokens.AliasToken) for t in yaml.scan(raw)):
            raise ValueError("YAML aliases are unsupported")
        data = yaml.safe_load(raw)
    except (yaml.YAMLError, RecursionError, UnicodeError) as exc:
        raise ValueError("Invalid YAML configuration") from exc
    if not isinstance(data, dict):
        raise ValueError("Expected a mapping in the configuration")
    return data


def _trusted(value: object) -> dict[str, tuple[str, ...]]:
    if not isinstance(value, dict):
        raise ValueError("arp.whitelist must be a mapping")
    trusted = {}
    for ip, macs in value.items():
        key = str(IPv4Address(str(ip)))
        values = macs if isinstance(macs, list) else [macs]
        if not values or not all(
            isinstance(m, str) and re.fullmatch(r"(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}", m)
            for m in values
        ):
            raise ValueError("Invalid trusted MAC address")
        trusted[key] = tuple(m.lower() for m in values)
    return trusted


def load_config(path: Path | None = None) -> Config:
    """Load defaults and merge only explicitly supplied fields."""
    cfg = _read(DEFAULT if DEFAULT.exists() else SOURCE)
    for group, values in (_read(path) if path else {}).items():
        if group not in cfg or not isinstance(values, dict) or values.keys() - cfg[group].keys():
            raise ValueError(f"Unknown or invalid configuration section/field in {group!r}")
        cfg[group].update(values)
    cfg["arp"]["whitelist"] = _trusted(cfg["arp"]["whitelist"])
    for group, entries in cfg.items():
        for key, value in entries.items():
            if key == "whitelist":
                continue
            if key == "enabled":
                ok = type(value) is bool
            elif key in ("window_seconds", "entropy_threshold"):
                ok = (
                    type(value) in (float, int)
                    and 0 < value <= (8 if key == "entropy_threshold" else 86400)
                    and math.isfinite(value)
                )
            else:
                ok = type(value) is int and 1 <= value <= (
                    63 if key == "max_label_length" else 65536
                )
            if not ok:
                raise ValueError(f"Invalid value for {group}.{key}")
    return cfg
