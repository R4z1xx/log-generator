"""Template rendering: Jinja2 templates in vendor-native formats -> Event objects."""

from __future__ import annotations

import base64
import json
import ipaddress
import itertools
import random
import uuid
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

import jinja2
from faker import Faker
from jinja2.nativetypes import NativeEnvironment

from . import windows
from .cloud import AwsAccount, stable, stable_uuid
from .geo import HOSTING_ASNS, HOSTING_BY_CC, ISP_ASNS, Geo
from .config import ConfigError, load_yaml
from .events import FACILITIES, SEVERITIES, Event
from .inventory import Host, Inventory, User


# --------------------------------------------------------------------------- source specs
@dataclass
class SourceSpec:
    name: str
    dir: Path
    description: str = ""
    syslog_format: str = "rfc3164"
    file_format: str = "body"
    facility: int = 1
    severity: int = 6
    app: str | None = None
    rate: float = 1.0
    weights: dict[str, float] = field(default_factory=dict)
    windows: bool = False
    enabled: bool = True
    diurnal: bool = True

    def default_format(self, output_kind: str) -> str:
        return self.syslog_format if output_kind == "syslog" else self.file_format


def _facility(v: Any) -> int:
    if isinstance(v, int):
        return v
    if str(v) not in FACILITIES:
        raise ConfigError(f"unknown syslog facility {v!r}")
    return FACILITIES[str(v)]


def _severity(v: Any) -> int:
    if isinstance(v, int):
        return v
    return SEVERITIES.get(str(v).lower(), 6)


def load_sources(templates_dir: str | Path, overrides: dict[str, dict]) -> dict[str, SourceSpec]:
    root = Path(templates_dir)
    if not root.is_dir():
        raise ConfigError(f"templates directory not found: {root}")
    specs: dict[str, SourceSpec] = {}
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        meta_file = d / "source.yml"
        if not meta_file.is_file():
            continue
        meta = load_yaml(meta_file) or {}
        ov = (overrides or {}).get(d.name) or {}
        weights = dict(meta.get("templates") or {})
        weights.update(ov.get("templates") or {})
        for t in weights:
            if not (d / f"{t}.j2").is_file():
                raise ConfigError(f"source {d.name}: template {t}.j2 not found in {d}")
        specs[d.name] = SourceSpec(
            name=d.name, dir=d, description=meta.get("description", ""),
            syslog_format=ov.get("syslog_format", meta.get("syslog_format", "rfc3164")),
            file_format=ov.get("file_format", meta.get("file_format", "body")),
            facility=_facility(ov.get("facility", meta.get("facility", "user"))),
            severity=_severity(ov.get("severity", meta.get("severity", "info"))),
            app=meta.get("app"),
            rate=float(ov.get("rate", meta.get("rate", 1.0))),
            weights={k: float(v) for k, v in weights.items() if float(v) > 0},
            windows=bool(meta.get("windows", False)),
            enabled=bool(ov.get("enabled", True)),
            diurnal=bool(ov.get("diurnal", meta.get("diurnal", True))),
        )
    unknown = set(overrides or {}) - set(specs)
    if unknown:
        raise ConfigError(f"config references unknown sources: {sorted(unknown)} (have {sorted(specs)})")
    return specs


# --------------------------------------------------------------------------- helpers
def xml_escape(v: Any) -> str:
    return escape("" if v is None else str(v))


def attr_escape(v: Any) -> str:
    return escape("" if v is None else str(v), {"'": "&apos;", '"': "&quot;"})


class Helpers:
    """Functions exposed to templates and scenario expressions."""

    def __init__(self, inv: Inventory, rng: random.Random, fake: Faker, tz: ZoneInfo):
        self.inv = inv
        self.rng = rng
        self.fake = fake
        self.tz = tz
        self._counters: dict[str, itertools.count] = {}
        self._audit_ids: dict[str, list] = {}
        self.geo_db = Geo()
        cc = inv.country
        office_isp = ISP_ASNS.get(cc, [(3215, "Orange S.A.")])[0]
        for ip in inv.egress_ips + [h.public_ip for h in inv.hosts if getattr(h, "public_ip", None)]:
            self.geo_db.pin(ip, cc, office_isp)
        for a in inv.cloud.aws_accounts:
            for ip in a.nat_ips:
                self.geo_db.pin(ip, inv.cloud.region_country(a.region), (16509, "Amazon.com, Inc."))
        self._home: dict[str, str] = {}
        for u in inv.users:
            if not u.service:
                self.home_ip(u)
        from .auditd import Audit
        self.audit = Audit(self)

    # entities
    def pick_user(self, admin: bool | None = None, department: str | None = None, service: bool | None = False) -> User:
        pool = self.inv.users_where(admin=admin, service=service, department=department) or self.inv.users_where()
        return self.rng.choice(pool)

    def pick_host(self, role: str | list | None = None, os: str | None = None) -> Host:
        pool = self.inv.hosts_where(role=role, os=os)
        if not pool:
            raise ValueError(f"no host in inventory with role={role!r} os={os!r}")
        return self.rng.choice(pool)

    def get_host(self, name: str) -> Host:
        h = self.inv.host(name)
        if not h:
            raise ValueError(f"unknown host {name!r}")
        return h

    def get_user(self, sam: str) -> User:
        u = self.inv.user(sam)
        if not u:
            raise ValueError(f"unknown user {sam!r}")
        return u

    def as_user(self, u: Any) -> User:
        """Accept a User or a sam string (inventory lookup, else a synthetic domain account)."""
        if isinstance(u, User):
            return u
        found = self.inv.user(str(u))
        if found:
            return found
        sam = str(u)
        rid = 5000 + int.from_bytes(sam.lower().encode()[:4].ljust(4, b"\0"), "big") % 4000
        return User(sam=sam, first=sam, last="", department="IT", title="", email=f"{sam}@{self.inv.email_domain}",
                    rid=rid, sid=f"{self.inv.domain_sid}-{rid}")

    def winpath(self, *parts: Any) -> str:
        """winpath('C:', 'Users', user, 'Downloads') -> C:\\Users\\jdoe\\Downloads (no escaping headaches)."""
        return "\\".join(str(p).strip("\\") for p in parts if str(p))

    def owner_of(self, host: Host) -> User | None:
        return self.inv.user(host.owner) if host and host.owner else None

    def ext_ip(self, country: str | None = None, hosting: bool = False) -> str:
        """Random public IP. With `country`, the IP geolocates there (hosting=True: VPS provider ASN)."""
        while True:
            ip = self.fake.ipv4_public()
            a = ipaddress.ip_address(ip)
            if a.is_global and not a.is_multicast and ip not in self.geo_db.pins:
                break
        if country or hosting:
            cc = (country or self.geo_db.cc(ip)).upper()
            asn = self.rng.choice(HOSTING_BY_CC.get(cc, HOSTING_ASNS) if hosting else ISP_ASNS.get(cc, HOSTING_ASNS))
            self.geo_db.pin(ip, cc, asn)
        return ip

    def geo(self, ip: Any) -> str:
        """Stable country name for an IP, like a GeoIP lookup: same IP -> same country, private -> Reserved."""
        ip = str(ip)
        if self.inv.is_internal(ip):
            return "Reserved"
        return self.geo_db.name(ip)

    def geo_cc(self, ip: Any) -> str:
        """ISO country code as a cloud provider sees the IP (office NAT = company country); "" if private."""
        ip = str(ip)
        if ip not in self.geo_db.pins and self.inv.is_internal(ip):
            return ""
        return self.geo_db.cc(ip)

    def geo_city(self, ip: Any) -> dict:
        """{cc, country, city, state, lat, lon} for an IP."""
        return self.geo_db.city(str(ip))

    def asn(self, ip: Any) -> dict:
        n, org = self.geo_db.asn(str(ip))
        return {"number": n, "org": org}

    def home_ip(self, user: Any) -> str:
        """A user's stable home/remote connection: always the same IP, in the company country."""
        u = self.as_user(user)
        ip = self._home.get(u.sam)
        if ip is None:
            r = random.Random(f"{self.inv.seed}:{self.inv.domain}:home:{u.sam}")
            while True:
                ip = str(ipaddress.IPv4Address(r.getrandbits(32)))
                a = ipaddress.ip_address(ip)
                if a.is_global and not a.is_multicast and ip not in self.geo_db.pins:
                    break
            isps = ISP_ASNS.get(self.inv.country, [(3215, "Orange S.A.")])
            self.geo_db.pin(ip, self.inv.country, isps[r.randrange(len(isps))])
            self._home[u.sam] = ip
        return ip

    def office_hours(self, now: datetime | None = None) -> bool:
        n = (now or datetime.now(self.tz)).astimezone(self.tz)
        return n.weekday() < 5 and 8 <= n.hour < 19

    def user_ip(self, user: Any, now: datetime | None = None) -> str:
        """Where a user's cloud/SaaS traffic comes from: the office NAT during office hours (mostly),
        otherwise their home connection."""
        if self.office_hours(now) and self.rng.random() < 0.8:
            return self.egress_ip()
        return self.home_ip(user)

    # cloud
    def upn(self, user: Any) -> str:
        return self.as_user(user).email

    def cloud_user(self, provider: str = "m365") -> User:
        """A user who works in that cloud: aws / gcp / azure follow the inventory access lists."""
        c = self.inv.cloud
        depts = {"aws": list(c.aws_permission_sets), "gcp": c.gcp_access, "azure": c.azure_access}.get(provider)
        pool = [u for u in self.inv.users if not u.service and (depts is None or u.department in depts)]
        return self.rng.choice(pool or self.inv.users_where())

    def aws_permission_set(self, user: Any) -> str:
        sets = self.inv.cloud.aws_permission_sets.get(self.as_user(user).department) or ["ReadOnlyAccess"]
        return self.rng.choice(sets)

    def aws_account(self, env: str | None = None) -> AwsAccount:
        if env:
            a = self.inv.cloud.aws_account(env)
            if a is None:
                raise ValueError(f"no AWS account {env!r}")
            return a
        return self.rng.choices(self.inv.cloud.aws_accounts,
                                weights=[6 if a.env == "prod" else 3 if a.env == "dev" else 1
                                         for a in self.inv.cloud.aws_accounts])[0]

    def aws_temp_key(self) -> str:
        return "ASIA" + "".join(self.rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))

    def aws_identity(self, account: Any, user: Any = None, role: str | None = None, iam_user: str | None = None,
                     service: str | None = None, session: str | None = None, mfa: bool = True,
                     now: datetime | None = None) -> dict:
        """CloudTrail userIdentity block.
        user=...      human via IAM Identity Center (AssumedRole AWSReservedSSO_<permission set>_<id>)
        role=...      workload role session (Lambda, EC2, CI)
        iam_user=...  long-term IAM user access key
        service=...   AWS service principal (AWSService)"""
        acct = account if isinstance(account, AwsAccount) else self.aws_account(str(account))
        aid = acct.id
        if service:
            return {"type": "AWSService", "invokedBy": service}
        if iam_user:
            return {"type": "IAMUser", "principalId": "AIDA" + stable(f"{aid}:user:{iam_user}", 17),
                    "arn": f"arn:aws:iam::{aid}:user/{iam_user}", "accountId": aid,
                    "accessKeyId": "AKIA" + stable(f"{aid}:key:{iam_user}", 16), "userName": iam_user}
        now = now or datetime.now(timezone.utc)
        if user is not None:
            u = self.as_user(user)
            ps = role or self.aws_permission_set(u)
            rname = f"AWSReservedSSO_{ps}_{stable(f'{aid}:ps:{ps}', 16, '0123456789abcdef')}"
            session = session or u.email
            issuer = f"arn:aws:iam::{aid}:role/aws-reserved/sso.amazonaws.com/{self.inv.cloud.aws_sso_region}/{rname}"
        else:
            rname = role or self.rng.choice(acct.roles)
            if not session:  # session name follows the workload type, as AWS sets it
                if "github" in rname:
                    session = "GitHubActions"
                elif "lambda" in rname or rname.startswith(("SecurityAudit", "guardduty")):
                    session = self.rng.choice(acct.functions)
                elif "backup" in rname:
                    session = f"AWSBackup-{self.hexid(8)}"
                else:
                    session = self.rng.choice(acct.instances)
            issuer = f"arn:aws:iam::{aid}:role/{rname}"
        rid = "AROA" + stable(f"{aid}:role:{rname}", 17)
        created = (now - timedelta(minutes=self.rng.randint(1, 55))).astimezone(timezone.utc)
        return {"type": "AssumedRole", "principalId": f"{rid}:{session}",
                "arn": f"arn:aws:sts::{aid}:assumed-role/{rname}/{session}", "accountId": aid,
                "accessKeyId": self.aws_temp_key(),
                "sessionContext": {"sessionIssuer": {"type": "Role", "principalId": rid, "arn": issuer, "accountId": aid,
                                                     "userName": rname},
                                   "webIdFederationData": {},
                                   # federated (Identity Center/SAML) sessions never carry MFA here: it happens at the IdP
                                   "attributes": {"creationDate": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                                  "mfaAuthenticated": "false"}}}

    def aws_ip(self, account: Any) -> str:
        acct = account if isinstance(account, AwsAccount) else self.aws_account(str(account))
        return self.rng.choice(acct.nat_ips)

    def entra_audit_id(self, prefix: str, corr: str) -> str:
        """AuditLogs properties.id: <service prefix>_<correlationId>_<5 chars>_<number>; the suffix is shared and
        the number grows across the records of one correlation (e.g. the 4 records of a consent)."""
        st = self._audit_ids.get(corr)
        if st is None:
            st = self._audit_ids[corr] = [self.stable("aadid:" + corr, 5, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
                                          self.rng.randint(100_000, 399_999_999)]
            if len(self._audit_ids) > 5000:
                self._audit_ids.pop(next(iter(self._audit_ids)))
        st[1] += self.rng.randint(5, 900)
        return f"{prefix}_{corr}_{st[0]}_{st[1]}"

    # Entra AuditLogs building blocks (modifiedProperties values are JSON-encoded strings in the export)
    def aad_by_user(self, user: Any, ip: str) -> dict:
        return {"user": {"id": self.entra_oid(user), "displayName": None, "userPrincipalName": self.upn(user),
                         "ipAddress": ip, "roles": []}}

    def aad_by_app(self, name: str) -> dict:
        return {"app": {"appId": None, "displayName": name, "servicePrincipalId": self.inv.cloud.object_id("sp:" + name),
                        "servicePrincipalName": None}}

    def aad_prop(self, name: str, new: Any = None, old: Any = None) -> dict:
        enc = lambda v: None if v is None else json.dumps(v, separators=(",", ":"), ensure_ascii=False)
        return {"displayName": name, "oldValue": enc(old), "newValue": enc(new)}

    def aad_target(self, type: str, id: str, display: str | None = None, upn: str | None = None,
                   props: list | None = None) -> dict:
        t = {"id": id, "displayName": display, "type": type, "userPrincipalName": upn,
             "modifiedProperties": props or [], "administrativeUnits": []}
        if upn is None:
            del t["userPrincipalName"]
        return t

    def aad_user(self, user: Any, props: list | None = None, display: bool = False) -> dict:
        u = self.as_user(user)
        return self.aad_target("User", self.entra_oid(u), f"{u.first} {u.last}".strip() if display else None,
                               self.upn(u), props)

    @staticmethod
    def aad_grant_id(client: str, resource: str, principal: str | None = None) -> str:
        """oAuth2PermissionGrant id: base64url of the little-endian GUIDs client + resource (+ principal)."""
        raw = b"".join(uuid.UUID(g).bytes_le for g in (client, resource, principal) if g)
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    def ms_ip(self) -> str:
        """An Entra front-end address (portal back-ends, SSPR, B2B invitations, first-party service writes)."""
        net = self.rng.choice([(40, 126, 0, 63), (20, 190, 128, 191), (40, 81, 0, 15), (52, 150, 0, 63)])
        return f"{net[0]}.{net[1]}.{self.rng.randint(net[2], net[3])}.{self.rng.randint(1, 254)}"

    def linux_uid(self, user: Any) -> int:
        """uid of a directory user on the Linux servers (same value in auth.log and audit.log)."""
        name = str(getattr(user, "sam", user))
        if name == "root":
            return 0
        return 1000 + (self.as_user(user).rid or 0) % 500

    def entra_oid(self, who: Any) -> str:
        return self.inv.cloud.object_id(getattr(who, "sam", None) or str(who))

    def stable(self, key: str, n: int = 16, chars: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") -> str:
        return stable(str(key), n, chars)

    def stable_uuid(self, key: str) -> str:
        return stable_uuid(str(key))

    def int_ip(self, network: str = "workstations") -> str:
        net = self.inv.networks[network]
        return str(net.network_address + self.rng.randint(2, net.num_addresses - 2))

    def egress_ip(self) -> str:
        return self.rng.choice(self.inv.egress_ips)

    def mal_domain(self) -> str:
        if self.inv.malicious_domains:
            return self.rng.choice(self.inv.malicious_domains)
        return f"{self.fake.word()}-{self.fake.word()}.{self.rng.choice(['top', 'xyz', 'click', 'icu', 'site'])}"

    # random primitives
    def choice(self, seq: Iterable) -> Any:
        return self.rng.choice(list(seq))

    def sample(self, seq: Iterable, k: int) -> list:
        s = list(seq)
        return self.rng.sample(s, min(k, len(s)))

    def randint(self, a: int, b: int) -> int:
        return self.rng.randint(int(a), int(b))

    def chance(self, p: float) -> bool:
        return self.rng.random() < float(p)

    def weighted(self, mapping: dict) -> Any:
        keys = list(mapping)
        return self.rng.choices(keys, weights=[float(mapping[k]) for k in keys], k=1)[0]

    def wpick(self, items: Iterable) -> Any:
        """Pick from tuples/lists whose last element is the weight: wpick([(a, b, 10), (c, d, 1)])."""
        items = list(items)
        return self.rng.choices(items, weights=[float(i[-1]) for i in items], k=1)[0]

    def lognormal(self, mu: float, sigma: float, lo: int = 0, hi: int | None = None) -> int:
        v = int(self.rng.lognormvariate(mu, sigma))
        v = max(lo, v)
        return min(v, hi) if hi is not None else v

    def port(self) -> int:
        return self.rng.randint(49152, 65535)

    def pid(self) -> int:
        return self.rng.randrange(400, 32000, 4)

    def hexid(self, n: int = 8) -> str:
        return "".join(self.rng.choice("0123456789abcdef") for _ in range(n))

    def logon_id(self) -> str:
        return hex(self.rng.randint(0x10000, 0xFFFFFFF))

    def uuid(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    def guid(self) -> str:
        return "{" + self.uuid().upper() + "}"

    def md5(self) -> str:
        return self.hexid(32).upper()

    def sha256(self) -> str:
        return self.hexid(64).upper()

    def seq(self, name: str, start: int = 1000) -> int:
        c = self._counters.get(name)
        if c is None:
            c = self._counters[name] = itertools.count(start + self.rng.randint(0, 100_000))
        return next(c)

    def clock(self) -> datetime:
        """Current UTC time, for scenario expressions (templates get `now`)."""
        return datetime.now(timezone.utc)


def _filters() -> dict[str, Any]:
    def ts(dt: datetime, fmt: str) -> str:
        return dt.strftime(fmt)

    def utc(dt: datetime) -> datetime:
        return dt.astimezone(timezone.utc)

    def win_ts(dt: datetime) -> str:  # 2026-12-07T10:22:31.1234567Z
        u = dt.astimezone(timezone.utc)
        return u.strftime("%Y-%m-%dT%H:%M:%S.") + f"{u.microsecond:06d}0Z"

    def sysmon_ts(dt: datetime) -> str:  # 2026-12-07 10:22:31.123
        u = dt.astimezone(timezone.utc)
        return u.strftime("%Y-%m-%d %H:%M:%S.") + f"{u.microsecond // 1000:03d}"

    def epoch(dt: datetime) -> int:
        return int(dt.timestamp())

    def epoch_ms(dt: datetime) -> str:
        return f"{dt.timestamp():.3f}"

    def epoch_ns(dt: datetime) -> int:
        us = int(dt.timestamp() * 1_000_000)
        return us * 1000 + us * 7919 % 1000  # pseudo sub-microsecond digits, like FortiOS eventtime

    def tzoffset(dt: datetime, colon: bool = False) -> str:
        z = dt.strftime("%z")
        return f"{z[:3]}:{z[3:]}" if colon else z

    def isoz(dt: datetime, frac: int = 0, z: bool = True) -> str:
        """UTC ISO-8601 with `frac` fractional digits (0, 3, 6, 7 or 9): CloudTrail 0, GCP 6/9, Azure 7."""
        u = dt.astimezone(timezone.utc)
        out = u.strftime("%Y-%m-%dT%H:%M:%S")
        if frac:  # nanosecond sources (GCP) get pseudo sub-microsecond digits rather than a tell-tale "000"
            out += "." + (f"{u.microsecond:06d}{u.microsecond * 7919 % 1000:03d}")[:frac]
        return out + ("Z" if z else "")

    def to_json(v: Any) -> str:
        """Compact JSON keeping key order (vendor field order), unlike Jinja's sorted, HTML-escaped tojson."""
        return json.dumps(v, separators=(",", ":"), ensure_ascii=False, default=str)

    def prune(d: dict, *keys: str) -> dict:
        """Drop the listed keys when their value is None (optional fields absent from the record)."""
        return {k: v for k, v in d.items() if not (k in keys and v is None)}

    def b64utf16(s: str) -> str:  # PowerShell -EncodedCommand
        return base64.b64encode(str(s).encode("utf-16-le")).decode()

    return {"b64utf16": b64utf16, "x": xml_escape, "xa": attr_escape, "ts": ts, "utc": utc, "win_ts": win_ts,
            "sysmon_ts": sysmon_ts, "epoch": epoch, "epoch_ms": epoch_ms, "epoch_ns": epoch_ns,
            "tzoffset": tzoffset, "isoz": isoz, "json": to_json, "from_json": json.loads, "prune": prune}


# --------------------------------------------------------------------------- renderer
class Renderer:
    """Owns the Jinja environments, helpers and source specs."""

    def __init__(self, cfg: dict, inv: Inventory, rng: random.Random):
        self.cfg = cfg
        self.inv = inv
        self.rng = rng
        self.tz = ZoneInfo(cfg.get("timezone") or inv.timezone)
        fake = Faker(inv.raw.get("locale", "en_US"))
        fake.seed_instance(rng.getrandbits(32))
        self.helpers = Helpers(inv, rng, fake, self.tz)
        self.windows_format = cfg["windows"]["format"]
        self.sources = load_sources(cfg["paths"]["templates"], cfg.get("sources") or {})
        self.env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(cfg["paths"]["templates"]),
            undefined=jinja2.StrictUndefined, trim_blocks=True, lstrip_blocks=True,
            keep_trailing_newline=False, autoescape=False,
        )
        self.native = NativeEnvironment(undefined=jinja2.StrictUndefined)
        for e in (self.env, self.native):
            e.filters.update(_filters())
            e.globals.update(self.globals())
        self._expr_cache: dict[str, Any] = {}

    def globals(self) -> dict[str, Any]:
        h = self.helpers
        g = {name: getattr(h, name) for name in dir(h) if not name.startswith("_") and callable(getattr(h, name))}
        g.update(inv=self.inv, fake=h.fake, fw=self.inv.firewall, timedelta=timedelta, cloud=self.inv.cloud,
                 audit=h.audit)
        return g

    def now(self) -> datetime:
        return datetime.now(self.tz)

    # -- scenario expressions: "{{ pick_host('workstation') }}" -> Host object
    def evaluate(self, value: Any, ctx: dict[str, Any]) -> Any:
        if isinstance(value, str) and ("{{" in value or "{%" in value):
            t = self._expr_cache.get(value)
            if t is None:
                t = self._expr_cache[value] = self.native.from_string(value)
            with warnings.catch_warnings():  # native literal_eval on Windows paths ("C:\\P...")
                warnings.simplefilter("ignore", SyntaxWarning)
                out = t.render(**ctx)
            return "..." if out is Ellipsis else out  # literal_eval("...") is Ellipsis, never what a scenario meant
        if isinstance(value, dict):
            return {k: self.evaluate(v, ctx) for k, v in value.items()}
        if isinstance(value, list):
            return [self.evaluate(v, ctx) for v in value]
        return value

    def render(self, source: str, template: str, vars: dict[str, Any] | None = None,
               now: datetime | None = None) -> list[Event]:
        spec = self.sources.get(source)
        if spec is None:
            raise ConfigError(f"unknown source {source!r}")
        now = (now or self.now()).astimezone(self.tz)
        tmpl = self.env.get_template(f"{source}/{template}.j2")
        ctx = {"now": now, "source": source, **(vars or {})}
        module = tmpl.make_module(ctx)
        text = str(module)
        host = getattr(module, "meta_host", None)
        app = getattr(module, "meta_app", None) or spec.app
        pid = getattr(module, "meta_pid", None)
        sev = getattr(module, "meta_severity", None)
        events: list[Event] = []
        ts = now
        # split on newlines only: str.splitlines() also breaks on \x1c-\x1e, and auditd ENRICHED records use \x1d
        for line in text.split("\n"):
            line = line.strip(" \t\r")
            if not line:
                continue
            ev_host = str(host) if host else self.inv.firewall["name"]
            body = line
            ev_app = app
            if spec.windows:
                info = windows.xml_info(line)
                ev_host = info.get("computer") or ev_host
                ev_app = info.get("provider") or app
                if self.windows_format == "json":
                    body = windows.xml_to_json(line)
            if events:  # consecutive lines of one process are microseconds apart, never identical
                ts = ts + timedelta(microseconds=self.helpers.rng.randint(40, 900))
            events.append(Event(source=source, body=body, ts=ts, host=ev_host, app=ev_app, pid=pid,
                                facility=spec.facility,
                                severity=_severity(sev) if sev is not None else spec.severity))
        return events
