"""Strict YAML overrides. No executable tags or implicit fallback on typos."""

import math
import re
from ipaddress import IPv4Address, ip_network
from pathlib import Path
from typing import Any

import yaml

Config = dict[str, dict[str, Any]]
DEFAULT = Path(__file__).parent / "defaults" / "default.yaml"
SOURCE = Path(__file__).parent.parent / "config" / "default.yaml"


class _UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node: yaml.nodes.MappingNode, deep: bool = False) -> dict[str, Any]:
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise ValueError("Duplicate YAML keys are unsupported")
        return mapping


def _read(path: Path) -> dict[str, Any]:
    with path.open("rb") as stream:
        raw = stream.read(262145)
    if len(raw) > 262144:
        raise ValueError("Configuration exceeds 256 KiB")
    try:
        if any(isinstance(t, yaml.tokens.AliasToken) for t in yaml.scan(raw)):
            raise ValueError("YAML aliases are unsupported")
        data = yaml.load(raw, Loader=_UniqueLoader)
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


def _allowlist(key: str, values: object) -> tuple[str, ...]:
    if not isinstance(values, list) or not all(isinstance(s, str) for s in values):
        raise ValueError(f"{key} must be a list of strings")
    result = set()
    for item in values:
        if key == "trusted_sources":
            network = ip_network(item, strict=True)
            if not network.prefixlen or "%" in item:
                raise ValueError("Expected a specific source address or subnet")
            result.add(str(network))
        else:
            name = item.removesuffix(".").lower()
            if (
                not item.isascii()
                or len(name) > 253
                or "." not in name
                or not all(
                    re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in name.split(".")
                )
            ):
                raise ValueError(f"Expected a domain without wildcards in {key}")
            result.add(name)
    return tuple(sorted(result))


PROFILES = ("default", "office", "guest")
ROLES = ("printer", "server", "laptop", "workstation", "router", "sensor")


def _devices(value: object) -> dict[str, dict[str, str]]:
    if not isinstance(value, dict):
        raise ValueError("inventory.devices must be a mapping")
    devices = {}
    for address, record in value.items():
        key = str(IPv4Address(str(address)))
        if not isinstance(record, dict) or set(record) != {"mac", "role"}:
            raise ValueError("A device requires only mac and role")
        if record["role"] not in ROLES or not isinstance(record["mac"], str):
            raise ValueError("Invalid device role or MAC")
        mac = _trusted({key: record["mac"]})[key][0]
        if mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
            raise ValueError("Expected a unicast device MAC")
        devices[key] = {"role": record["role"], "mac": mac}
    return devices


def load_config(path: Path | None = None, profile: str = "default") -> Config:
    """Load defaults and merge only explicitly supplied fields."""
    cfg = _read(DEFAULT if DEFAULT.exists() else SOURCE)
    if profile not in PROFILES:
        raise ValueError("Unknown segment profile")
    layers = []
    if profile != "default":
        layers.append((DEFAULT if DEFAULT.exists() else SOURCE).with_name(profile + ".yaml"))
    if path:
        layers.append(path)
    for layer in layers:
        for group, values in _read(layer).items():
            if (
                group not in cfg
                or not isinstance(values, dict)
                or values.keys() - cfg[group].keys()
            ):
                raise ValueError(f"Unknown or invalid configuration section/field in {group!r}")
            cfg[group].update(values)
    cfg["arp"]["whitelist"] = _trusted(cfg["arp"]["whitelist"])
    for group, entries in cfg.items():
        for key, value in entries.items():
            if key == "devices":
                entries[key] = _devices(value)
                continue
            if key == "trusted_servers":
                if not isinstance(value, list):
                    raise ValueError("Expected a list of DHCP server IPv4 addresses")
                entries[key] = frozenset(str(IPv4Address(str(ip))) for ip in value)
                continue
            if key in ("max_bytes", "backups", "threshold"):
                lo, hi = {"max_bytes": (1024, 2**30), "backups": (1, 50), "threshold": (2, 65536)}[
                    key
                ]
                if type(value) is not int or not lo <= value <= hi:
                    raise ValueError(f"Invalid value for {group}.{key}")
                continue
            if key == "whitelist":
                continue
            if key in ("trusted_sources", "trusted_domains", "cloud_domains", "dnsbl_zones"):
                entries[key] = _allowlist(key, value)
                continue
            if key == "tunnel_threshold" and type(value) is int and value < 2:
                raise ValueError("A tunnel alert requires at least two distinct observations")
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
