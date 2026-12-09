"""The fictitious company: users, hosts, networks. Deterministic for a given inventory seed."""

from __future__ import annotations

import hashlib
import ipaddress
import random
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from faker import Faker

from . import identity
from .cloud import Cloud
from .config import ConfigError, load_yaml


@dataclass
class Host:
    name: str
    ip: str
    role: str
    os: str
    fqdn: str
    mac: str
    owner: str | None = None
    public_ip: str | None = None
    services: list[int] = field(default_factory=list)

    @property
    def netbios(self) -> str:
        return self.name.upper()[:15]

    def __str__(self) -> str:  # makes {{ host }} render as the name in templates
        return self.name


@dataclass
class User:
    sam: str
    first: str
    last: str
    department: str
    title: str
    email: str
    rid: int
    sid: str
    admin: bool = False
    country: str = "FR"
    workstation: Host | None = None
    service: bool = False

    @property
    def display(self) -> str:
        return f"{self.first} {self.last}"

    def __str__(self) -> str:
        return self.sam


def _mac(seed: str) -> str:
    h = hashlib.sha256(seed.encode()).digest()
    # locally administered, unicast
    first = (h[0] | 0x02) & 0xFE
    return ":".join(f"{b:02x}" for b in [first, *h[1:6]])


class Inventory:
    """Loaded from inventory.yml. Everything derived is stable for a given `seed`."""

    def __init__(self, data: dict[str, Any], ident: dict[str, str] | None = None,
                 state_dir: str | Path | None = None):
        if not isinstance(data, dict):
            raise ConfigError("inventory must be a mapping")
        c = data.get("company") or {}
        self.identity = ident or identity.resolve(c, state_dir)
        data = identity.substitute(data, self.identity)
        c = data.get("company") or {}
        self.raw = data
        self.seed = int(data.get("seed", 1337))
        rng = random.Random(self.seed)
        fake = Faker(data.get("locale", "en_US"))
        fake.seed_instance(self.seed)

        self.company = self.identity["name"]
        self.code = self.identity["code"]
        self.domain = self.identity["domain"].lower()
        self.netbios_domain = self.identity["netbios"].upper()[:15]
        self.email_domain = self.identity["email_domain"]
        self.public_domain = self.identity["public_domain"]
        self.timezone = c.get("timezone", "UTC")
        self.country = c.get("country", "FR")
        sid_rng = random.Random(f"{self.seed}:{self.domain}")  # one domain SID per company
        self.domain_sid = c.get("domain_sid") or "S-1-5-21-{}-{}-{}".format(
            sid_rng.randint(1_000_000_000, 4_000_000_000),
            sid_rng.randint(1_000_000_000, 4_000_000_000),
            sid_rng.randint(1_000_000_000, 4_000_000_000),
        )

        nets = data.get("networks") or {}
        self.networks = {k: ipaddress.ip_network(v) for k, v in nets.items()}
        self.egress_ips: list[str] = list(data.get("egress_ips") or ["198.51.100.10"])
        self.dns_servers: list[str] = list(data.get("dns_servers") or [])
        fw = data.get("firewall") or {}
        self.firewall = {
            "name": fw.get("name", "FW01"),
            "serial": fw.get("serial", "FG100FTK00000001"),
            "vdom": fw.get("vdom", "root"),
            "interfaces": {"lan": "port1", "wan": "wan1", "dmz": "port3", "vpn": "ssl.root", **(fw.get("interfaces") or {})},
            "ip": fw.get("ip", "10.10.0.1"),
        }
        self.risky_countries = list(data.get("risky_countries") or ["RU", "CN", "KP", "IR", "NG"])
        self.malicious_domains = list(data.get("malicious_domains") or [])
        self.common_domains = list(data.get("common_domains") or ["www.google.com", "login.microsoftonline.com"])

        self._used_ips: set[str] = set()
        self.hosts: list[Host] = []
        for h in data.get("hosts") or []:
            self._add_host(h)

        # --- users ---
        self.users: list[User] = []
        next_rid = 1100
        auto = data.get("autogen") or {}
        departments = auto.get("departments") or ["IT", "Finance", "HR", "Sales", "Engineering"]
        titles = auto.get("titles") or {}
        for u in data.get("users") or []:
            self.users.append(self._make_user(u, next_rid, departments, titles, rng))
            next_rid += 1
        taken = {u.sam for u in self.users}
        for _ in range(int(auto.get("users", 0))):
            first, last = fake.first_name(), fake.last_name()
            sam = f"{first[0]}{last}".lower().replace("'", "").replace(" ", "")[:20]
            base, n = sam, 1
            while sam in taken:
                n += 1
                sam = f"{base}{n}"
            taken.add(sam)
            self.users.append(
                self._make_user({"sam": sam, "first": first, "last": last}, next_rid, departments, titles, rng)
            )
            next_rid += 1
        for s in data.get("service_accounts") or []:
            u = self._make_user({"sam": s, "first": s, "last": "", "department": "IT", "title": "Service Account"},
                                next_rid, departments, titles, rng)
            u.service = True
            self.users.append(u)
            next_rid += 1
        if not self.users:
            raise ConfigError("inventory has no users (set users: or autogen.users)")

        # --- one workstation per human user ---
        prefix = auto.get("workstation_prefix", f"{self.code}-WKS-")
        ws_net = self.networks.get("workstations")
        idx = 1
        for u in self.users:
            if u.service:
                continue
            name = f"{prefix}{idx:03d}"
            idx += 1
            ip = self._alloc_ip("workstations", rng) if ws_net else f"10.10.20.{idx}"
            host = self._add_host({"name": name, "ip": ip, "role": "workstation",
                                   "os": "windows_11", "owner": u.sam})
            u.workstation = host

        self.cloud = Cloud(data.get("cloud"), self.seed, self.code, self.domain, self.email_domain)

        self.by_name = {h.name.lower(): h for h in self.hosts}
        self.by_ip = {h.ip: h for h in self.hosts}
        self.by_sam = {u.sam.lower(): u for u in self.users}

    # ------------------------------------------------------------------ builders
    def _alloc_ip(self, net_name: str, rng: random.Random) -> str:
        net = self.networks[net_name]
        hosts = list(net.hosts()) if net.num_addresses <= 65536 else None
        for _ in range(10_000):
            ip = str(rng.choice(hosts)) if hosts else str(net.network_address + rng.randint(1, net.num_addresses - 2))
            if ip not in self._used_ips and not ip.endswith(".1"):
                return ip
        raise ConfigError(f"network {net_name} exhausted")

    def _add_host(self, h: dict) -> Host:
        if "name" not in h or "ip" not in h:
            raise ConfigError(f"host needs name and ip: {h}")
        os_ = h.get("os", "windows_server" if h.get("role") in ("domain_controller", "file_server") else "linux")
        name = h["name"]
        # Windows keeps the NetBIOS-style upper-case name in <Computer>; Linux hosts are lower-case
        fqdn = h.get("fqdn") or (f"{name}.{self.domain}" if os_.startswith("windows") else f"{name.lower()}.{self.domain}")
        host = Host(name=name, ip=str(h["ip"]), role=h.get("role", "server"), os=os_, fqdn=fqdn,
                    mac=h.get("mac") or _mac(f"{self.seed}:{name}"), owner=h.get("owner"),
                    public_ip=h.get("public_ip"), services=list(h.get("services") or []))
        self._used_ips.add(host.ip)
        self.hosts.append(host)
        return host

    def _make_user(self, u: dict, rid: int, departments: list[str], titles: dict, rng: random.Random) -> User:
        dept = u.get("department") or rng.choice(departments)
        title_choices = titles.get(dept) or ["Analyst", "Manager", "Specialist", "Associate"]
        sam = u["sam"]
        return User(
            sam=sam, first=u.get("first", sam), last=u.get("last", ""), department=dept,
            title=u.get("title") or rng.choice(title_choices),
            email=u.get("email") or f"{sam}@{self.email_domain}",
            rid=rid, sid=f"{self.domain_sid}-{rid}", admin=bool(u.get("admin", False)),
            country=u.get("country", self.country),
        )

    # ------------------------------------------------------------------ queries
    def hosts_where(self, role: str | Iterable[str] | None = None, os: str | None = None) -> list[Host]:
        roles = {role} if isinstance(role, str) else set(role) if role else None
        return [h for h in self.hosts
                if (roles is None or h.role in roles) and (os is None or h.os.startswith(os))]

    def users_where(self, admin: bool | None = None, service: bool | None = False,
                    department: str | None = None) -> list[User]:
        return [u for u in self.users
                if (admin is None or u.admin == admin)
                and (service is None or u.service == service)
                and (department is None or u.department == department)]

    def host(self, name: str) -> Host | None:
        return self.by_name.get(str(name).lower())

    def user(self, sam: str) -> User | None:
        return self.by_sam.get(str(sam).lower())

    def is_internal(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.networks.values()) or a.is_private

    def summary(self) -> dict[str, Any]:
        return {"company": self.company, "code": self.code, "domain": self.domain, "users": len(self.users),
                "hosts": dict(Counter(h.role for h in self.hosts))}


def load_inventory(path: str | Path, state_dir: str | Path | None = None) -> Inventory:
    return Inventory(load_yaml(path) or {}, state_dir=state_dir)
