"""Configuration loading with ${VAR:-default} environment interpolation."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


class ConfigError(Exception):
    """Raised for invalid or missing configuration."""


def _interpolate(value: Any) -> Any:
    if isinstance(value, str):
        def repl(m: re.Match) -> str:
            name, default = m.group(1), m.group(2)
            v = os.environ.get(name)
            if v is None or v == "":
                if default is None:
                    raise ConfigError(f"environment variable {name} is not set and has no default")
                return default
            return v

        new = _ENV_RE.sub(repl, value)
        # A value that was *only* an env reference gets YAML-typed (bools, ints).
        if new != value and _ENV_RE.fullmatch(value.strip()):
            try:
                return yaml.safe_load(new) if new != "" else ""
            except yaml.YAMLError:
                return new
        return new
    if isinstance(value, dict):
        return {k: _interpolate(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_interpolate(v) for v in value]
    return value


def load_yaml(path: str | Path, interpolate: bool = True) -> Any:
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"config file not found: {p}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise ConfigError(f"{p}: invalid YAML: {e}") from e
    return _interpolate(data) if interpolate else data


def deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


DEFAULTS: dict[str, Any] = {
    "seed": None,
    "timezone": None,  # falls back to inventory timezone
    "paths": {
        "inventory": "inventory.yml",
        "scenarios": "scenarios",
        "datasets": "datasets.yml",
        "templates": "/app/templates",
        "cache": "/data/cache",
        "state": "/data/state",
        "pcap": "/data/pcap",
        "heartbeat": "/tmp/loggen.heartbeat",
    },
    "baseline": {"enabled": True, "diurnal": True, "rate_multiplier": 1.0},
    "scenarios": {
        "enabled": True,
        "interval": {"min": 300, "max": 900},
        "start_delay": 30,
        "max_concurrent": 3,
        "include": ["*"],
        "exclude": [],
    },
    "replay": {"enabled": True, "fetch_on_start": True, "max_gap": 5.0, "speed": 1.0},
    "pcap": {"enabled": False, "baseline_interval": 60, "baseline_files": 10},
    "windows": {"format": "xml"},
    "stats_interval": 60,
    "sources": {},
    "outputs": [],
}


def load_config(path: str | Path) -> dict:
    p = Path(path)
    raw = load_yaml(p) or {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{p}: top level must be a mapping")
    cfg = deep_merge(DEFAULTS, raw)
    base = p.parent.resolve()
    for key, val in list(cfg["paths"].items()):
        if val and not os.path.isabs(str(val)):
            cfg["paths"][key] = str((base / str(val)).resolve())
    if cfg["windows"].get("format") not in ("xml", "json"):
        raise ConfigError("windows.format must be 'xml' or 'json'")
    return cfg
