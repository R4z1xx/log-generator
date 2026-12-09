"""Replay of real attack datasets (Splunk attack_data XML, OTRF/Mordor JSON).

Two transforms make replayed data useful for live detection:
  * timestamp rebase  - first event lands at "now", inter-event gaps kept (optionally compressed)
  * entity rewrite    - hosts, users, domains and internal IPs are mapped deterministically onto
                        the fake inventory, so the same source entity always becomes the same target.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import shutil
import tempfile
import urllib.request
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from . import windows
from .config import ConfigError, load_yaml
from .events import SEVERITIES, Event
from .inventory import Host, Inventory, User
from .timeutil import parse_iso, shift_text

log = logging.getLogger("loggen.replay")

CHANNEL_SOURCES = {
    "security": "windows_security",
    "microsoft-windows-sysmon/operational": "windows_sysmon",
    "microsoft-windows-powershell/operational": "windows_powershell",
    "windows powershell": "windows_powershell",
    "system": "windows_system",
}
DEFAULT_EXCLUDE = r"SplunkUniversalForwarder|splunkd\.exe|splunk-[a-z-]+\.exe|streamfwd\.exe|\\Splunk\\"
SYSTEM_ACCOUNTS = {
    "", "-", "system", "local service", "network service", "anonymous logon", "null sid",
    "administrator", "guest", "krbtgt", "defaultaccount", "wdagutilityaccount", "n/a",
}
USER_FIELDS = ("SubjectUserName", "TargetUserName", "User", "AccountName", "SamAccountName",
               "TargetUser", "SourceUser", "UserName")
DOMAIN_FIELDS = ("SubjectDomainName", "TargetDomainName", "Domain", "AccountDomain")
HOST_FIELDS = ("Computer", "Hostname", "WorkstationName", "SourceHostname", "DestinationHostname",
               "TargetServerName", "TargetInfo", "Workstation")
IP_FIELDS = ("IpAddress", "SourceIp", "DestinationIp", "ClientAddress", "SourceAddress", "DestAddress")
DC_RE = re.compile(r"(^|[-_.])dc\d*([-_.0-9]|$)|domain.?controller", re.I)
IPV4_RE = re.compile(r"^(?:::ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$")


# --------------------------------------------------------------------------- datasets
@dataclass
class Dataset:
    name: str
    files: list[dict]
    format: str = "xml"  # xml | json
    description: str = ""
    mitre: list[str] = field(default_factory=list)
    event_ids: list[int] = field(default_factory=list)
    channels: list[str] = field(default_factory=list)
    exclude_regex: str | None = DEFAULT_EXCLUDE
    include_regex: str | None = None
    max_events: int = 2000
    timestamp_field: str = "@timestamp"
    source: str | None = None  # force a source instead of routing by channel
    domains: dict[str, str] = field(default_factory=dict)  # extra literal domain rewrites

    def cache_dir(self, cache: str | Path) -> Path:
        return Path(cache) / "datasets" / self.name


def load_datasets(path: str | Path) -> dict[str, Dataset]:
    p = Path(path)
    if not p.is_file():
        return {}
    raw = load_yaml(p) or {}
    out: dict[str, Dataset] = {}
    for name, d in (raw.get("datasets") or {}).items():
        files = d.get("files") or ([{"url": d["url"]}] if d.get("url") else [])
        if not files:
            raise ConfigError(f"dataset {name}: needs url or files")
        fmt = d.get("format", "xml")
        if fmt not in ("xml", "json"):
            raise ConfigError(f"dataset {name}: format must be xml or json")
        out[name] = Dataset(
            name=name, files=files, format=fmt, description=d.get("description", ""),
            mitre=list(d.get("mitre") or []), event_ids=[int(x) for x in d.get("event_ids") or []],
            channels=[str(c).lower() for c in d.get("channels") or []],
            exclude_regex=d.get("exclude_regex", DEFAULT_EXCLUDE), include_regex=d.get("include_regex"),
            max_events=int(d.get("max_events", 2000)), timestamp_field=d.get("timestamp_field", "@timestamp"),
            source=d.get("source"), domains=dict(d.get("domains") or {}),
        )
    return out


def _download(url: str, dest: Path, max_bytes: int = 300 * 1024 * 1024) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "loggen/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        if r.status != 200:
            raise OSError(f"HTTP {r.status} for {url}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp:
            n = 0
            while chunk := r.read(1 << 16):
                n += len(chunk)
                if n > max_bytes:
                    raise OSError(f"{url}: larger than {max_bytes} bytes")
                tmp.write(chunk)
        head = Path(tmp.name).read_bytes()[:200]
        if head.startswith(b"version https://git-lfs"):
            Path(tmp.name).unlink()
            raise OSError(f"{url}: got a Git LFS pointer, use the media.githubusercontent.com URL")
        Path(tmp.name).replace(dest)


def fetch(ds: Dataset, cache: str | Path, force: bool = False) -> None:
    """Download (and unzip) dataset files into the cache. Idempotent."""
    d = ds.cache_dir(cache)
    marker = d / ".complete"
    if marker.exists() and not force:
        return
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    for i, f in enumerate(ds.files):
        url = f["url"]
        name = f.get("name") or f"{i:02d}-" + Path(url.split("?")[0]).name
        dest = d / name
        log.info("fetching %s -> %s", url, dest)
        _download(url, dest)
        if zipfile.is_zipfile(dest):
            with zipfile.ZipFile(dest) as z:
                for member in z.infolist():
                    base = Path(member.filename).name  # flatten, avoids path traversal
                    if member.is_dir() or not base or base.startswith("."):
                        continue
                    with z.open(member) as src, open(d / f"{i:02d}-{base}", "wb") as out:
                        shutil.copyfileobj(src, out)
            dest.unlink()
    marker.write_text(datetime.now(timezone.utc).isoformat())


# --------------------------------------------------------------------------- records
@dataclass
class Record:
    raw: str
    ts: datetime
    system: dict[str, str]
    data: dict[str, Any]

    @property
    def channel(self) -> str:
        return self.system.get("Channel", "")

    @property
    def computer(self) -> str:
        return self.system.get("Computer", "")

    def field(self, name: str) -> str | None:
        v = self.data.get(name, self.system.get(name))
        return v if isinstance(v, str) else (str(v) if v is not None else None)


def _parse_line(line: str, ds: Dataset) -> Record | None:
    line = line.strip()
    if ds.format == "xml":
        if not line.startswith("<Event"):
            return None
        try:
            p = windows.parse_xml(line)
        except Exception:
            return None
        ts = parse_iso(p["system"].get("SystemTime", ""))
        if not ts:
            return None
        return Record(line, ts, p["system"], p["data"])
    if not line.startswith("{"):
        return None
    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(rec, dict):
        return None
    ts = parse_iso(str(rec.get(ds.timestamp_field, "")))
    if not ts:
        return None
    system = {
        "Channel": str(rec.get("Channel", "")),
        "Computer": str(rec.get("Hostname") or rec.get("Computer") or ""),
        "EventID": str(rec.get("EventID", "")),
        "SourceName": str(rec.get("SourceName", "")),
    }
    return Record(line, ts, system, rec)


def load_records(ds: Dataset, files: Iterable[Path]) -> list[Record]:
    excl = re.compile(ds.exclude_regex, re.I) if ds.exclude_regex else None
    incl = re.compile(ds.include_regex, re.I) if ds.include_regex else None
    ids = set(ds.event_ids)
    recs: list[Record] = []
    for f in files:
        with open(f, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if excl and excl.search(line):
                    continue
                if incl and not incl.search(line):
                    continue
                r = _parse_line(line, ds)
                if r is None:
                    continue
                if ids and not (r.system.get("EventID", "").isdigit() and int(r.system["EventID"]) in ids):
                    continue
                if ds.channels and r.channel.lower() not in ds.channels:
                    continue
                recs.append(r)
    recs.sort(key=lambda r: r.ts)
    return recs[: ds.max_events] if ds.max_events else recs


# --------------------------------------------------------------------------- entity mapping
def _stable_index(salt: str, key: str, n: int) -> int:
    return int.from_bytes(hashlib.sha256(f"{salt}|{key.lower()}".encode()).digest()[:8], "big") % n


def _case_like(orig: str, repl: str) -> str:
    if orig.isupper():
        return repl.upper()
    if orig.islower():
        return repl.lower()
    return repl


class EntityMap:
    """Builds a consistent source->inventory mapping for one replay run."""

    def __init__(self, inv: Inventory, salt: str = "loggen", pins: dict[str, Any] | None = None):
        self.inv = inv
        self.salt = salt
        self.pins = pins or {}
        self.hosts: dict[str, Host] = {}
        self.users: dict[str, User] = {}
        self.ips: dict[str, str] = {}
        self.literals: dict[str, str] = {}
        self.exact: set[str] = set()

    # -- choice helpers
    def _pick_host(self, name: str) -> Host:
        if DC_RE.search(name.split(".")[0]):
            pin = self.pins.get("dc")
            if isinstance(pin, Host):
                return pin
            pool = self.inv.hosts_where(role="domain_controller") or self.inv.hosts_where(os="windows")
        else:
            pool = self.inv.hosts_where(role="workstation") or self.inv.hosts
        return pool[_stable_index(self.salt, "host:" + name, len(pool))]

    def _pick_user(self, name: str) -> User:
        pool = self.inv.users_where(service=False)
        return pool[_stable_index(self.salt, "user:" + name, len(pool))]

    def build(self, records: list[Record], extra_domains: dict[str, str] | None = None) -> None:
        computers = Counter(r.computer.lower() for r in records if r.computer)
        host_ips: dict[str, str] = {}
        hostnames: set[str] = set(computers)
        users: Counter[str] = Counter()
        domains_fqdn: set[str] = set()
        domains_nb: set[str] = set()
        ips: set[str] = set()

        for r in records:
            for f in HOST_FIELDS:
                v = (r.field(f) or "").strip().strip("\\")
                if v and v not in ("-", "localhost") and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{1,252}", v) \
                        and not IPV4_RE.match(v):
                    hostnames.add(v.lower())
            for f in DOMAIN_FIELDS:
                v = (r.field(f) or "").strip()
                if v and v.upper() not in ("NT AUTHORITY", "-", "BUILTIN", "WINDOW MANAGER", "FONT DRIVER HOST",
                                           "NT SERVICE"):
                    (domains_fqdn if "." in v else domains_nb).add(v)
            for f in USER_FIELDS:
                v = (r.field(f) or "").strip()
                if "\\" in v:
                    dom, v = v.split("\\", 1)
                    if dom.upper() not in ("NT AUTHORITY", "BUILTIN", "NT SERVICE", "WINDOW MANAGER",
                                           "FONT DRIVER HOST"):
                        (domains_fqdn if "." in dom else domains_nb).add(dom)
                if "@" in v:
                    v = v.split("@", 1)[0]
                lv = v.lower()
                if lv in SYSTEM_ACCOUNTS or lv.endswith("$") or lv.startswith(("dwm-", "umfd-", "s-1-")):
                    continue
                if re.fullmatch(r"[A-Za-z0-9._-]{2,64}", v):
                    users[lv] += 1
            for f in IP_FIELDS:
                m = IPV4_RE.match((r.field(f) or "").strip())
                if m:
                    ips.add(m.group(1))
            for hf, ipf in (("SourceHostname", "SourceIp"), ("DestinationHostname", "DestinationIp")):
                hn, ip = (r.field(hf) or "").lower(), (r.field(ipf) or "")
                if hn and hn != "-" and IPV4_RE.match(ip):
                    host_ips.setdefault(hn, IPV4_RE.match(ip).group(1))

        for name in hostnames:
            d = name.split(".", 1)
            if len(d) == 2 and "." in d[1]:
                domains_fqdn.add(d[1])

        # hosts: pin the busiest non-DC computer to the scenario victim, busiest DC to scenario dc
        victim = self.pins.get("victim")
        for name, _ in computers.most_common():
            short = name.split(".")[0]
            if isinstance(victim, Host) and not DC_RE.search(short) and not any(
                    h is victim for h in self.hosts.values()):
                self.hosts[short] = victim
        for name in sorted(hostnames):
            short = name.split(".")[0]
            if short not in self.hosts:
                self.hosts[short] = self._pick_host(short)

        # users: pin most frequent account to the scenario user
        pin_user = self.pins.get("user")
        for i, (u, _) in enumerate(users.most_common()):
            self.users[u] = pin_user if (i == 0 and isinstance(pin_user, User)) else self._pick_user(u)

        # IPs: host-paired first, then other internal IPs get a stable inventory address
        for hn, ip in host_ips.items():
            short = hn.split(".")[0]
            if short in self.hosts and _is_private(ip):
                self.ips[ip] = self.hosts[short].ip
        internal = [h.ip for h in self.inv.hosts]
        for ip in sorted(ips):
            if ip not in self.ips and _is_private(ip) and not ip.startswith("127."):
                self.ips[ip] = internal[_stable_index(self.salt, "ip:" + ip, len(internal))]

        # literal table used by the rewriter (longest first)
        lit: dict[str, str] = {}
        for d in domains_fqdn:
            lit[d.lower()] = self.inv.domain
        for d in domains_nb:
            lit[d.lower()] = self.inv.netbios_domain
        exact: set[str] = set()  # host names keep the inventory's exact case
        for short, h in self.hosts.items():
            lit[short] = h.name
            lit[short[:15]] = h.netbios
            exact.update({short, short[:15]})
            for d in domains_fqdn:
                lit[f"{short}.{d.lower()}"] = h.fqdn
                exact.add(f"{short}.{d.lower()}")
        for u, target in self.users.items():
            lit[u] = target.sam
        for ip, new in self.ips.items():
            lit[ip] = new
        for k, v in (extra_domains or {}).items():
            lit[k.lower()] = v
        self.literals = {k: v for k, v in lit.items() if k}
        self.exact = {k for k in exact if k in self.literals}

    def rewriter(self) -> Callable[[str], str]:
        if not self.literals:
            return lambda s: s
        keys = sorted(self.literals, key=len, reverse=True)
        rx = re.compile(r"(?<![\w.-])(" + "|".join(re.escape(k) for k in keys) + r")(?![\w-])", re.I)
        table, exact = self.literals, self.exact

        def sub(m: re.Match) -> str:
            k = m.group(1).lower()
            if k in exact and not m.group(1).isupper():
                return table[k]
            return _case_like(m.group(1), table[k])

        def rewrite(s: str) -> str:
            return rx.sub(sub, s)

        return rewrite


def _is_private(ip: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


# --------------------------------------------------------------------------- scheduling
def schedule(records: list[Record], start: datetime, max_gap: float, speed: float) -> list[datetime]:
    """New emission time for each record: first at `start`, gaps kept but capped at max_gap."""
    if not records:
        return []
    out = [start]
    speed = speed if speed > 0 else 1.0
    for prev, cur in zip(records, records[1:]):
        gap = (cur.ts - prev.ts).total_seconds()
        gap = min(max(gap, 0.0), max_gap) if max_gap > 0 else max(gap, 0.0)
        out.append(out[-1] + timedelta(seconds=gap / speed))
    return out


class Replayer:
    def __init__(self, cfg: dict, inv: Inventory, datasets: dict[str, Dataset], windows_format: str,
                 known_sources: set[str]):
        self.cfg = cfg
        self.inv = inv
        self.datasets = datasets
        self.windows_format = windows_format
        self.known_sources = known_sources
        self.cache = cfg["paths"]["cache"]
        self._records: dict[str, list[Record]] = {}

    def available(self, name: str) -> bool:
        ds = self.datasets.get(name)
        return bool(ds and (ds.cache_dir(self.cache) / ".complete").exists())

    def records(self, name: str) -> list[Record]:
        if name not in self._records:
            ds = self.datasets.get(name)
            if ds is None:
                raise ConfigError(f"unknown dataset {name!r}")
            if not self.available(name):
                raise FileNotFoundError(f"dataset {name} not fetched (run: loggen fetch {name})")
            files = sorted(p for p in ds.cache_dir(self.cache).iterdir() if p.is_file() and not p.name.startswith("."))
            self._records[name] = load_records(ds, files)
            log.info("dataset %s: %d events loaded", name, len(self._records[name]))
        return self._records[name]

    def _source_for(self, ds: Dataset, r: Record) -> str:
        if ds.source:
            return ds.source
        src = CHANNEL_SOURCES.get(r.channel.lower(), "windows_other")
        return src if src in self.known_sources else "windows_other"

    def build_events(self, name: str, start: datetime, pins: dict | None = None,
                     max_gap: float | None = None, speed: float | None = None) -> list[Event]:
        """Pre-render every event of a replay (with its target emission time in Event.ts)."""
        ds = self.datasets[name]
        recs = self.records(name)
        rcfg = self.cfg.get("replay") or {}
        times = schedule(recs, start, float(max_gap if max_gap is not None else rcfg.get("max_gap", 5.0)),
                         float(speed if speed is not None else rcfg.get("speed", 1.0)))
        em = EntityMap(self.inv, salt=f"{self.inv.seed}", pins=pins)
        em.build(recs, ds.domains)
        rewrite = em.rewriter()
        events: list[Event] = []
        for r, t in zip(recs, times):
            delta = t - r.ts
            line = rewrite(shift_text(r.raw, delta))
            host = rewrite(r.computer) or "-"
            body = line
            if ds.format == "xml" and self.windows_format == "json":
                body = windows.xml_to_json(line)
            elif ds.format == "json" and self.windows_format == "xml" and r.channel:
                try:
                    rec = json.loads(line)
                    ts = t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
                    body = windows.json_to_xml(rec, ts)
                except json.JSONDecodeError:
                    pass
            lvl = r.system.get("Level", "4")
            sev = {"1": "crit", "2": "err", "3": "warning"}.get(lvl, "info")
            events.append(Event(source=self._source_for(ds, r), body=body, ts=t, host=host,
                                app=r.system.get("SourceName") or None, facility=13,
                                severity=SEVERITIES[sev]))
        return events

    async def play(self, name: str, emit: Callable[[Event], None], pins: dict | None = None,
                   tz=None, **kw) -> int:
        now = datetime.now(timezone.utc)
        events = self.build_events(name, now, pins=pins, **kw)
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        for ev in events:
            wait = (ev.ts - now).total_seconds() - (loop.time() - t0)
            if wait > 0:
                await asyncio.sleep(wait)
            if tz is not None:
                ev.ts = ev.ts.astimezone(tz)
            emit(ev)
        return len(events)
