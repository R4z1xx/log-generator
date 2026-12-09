"""Company identity: a random fictitious company picked once per instance and persisted.

The identity (name, short code, AD domain, e-mail domain...) is written to the state volume the first
time the generator starts. Every later start, and every `loggen scenario` one-shot, reuses it.
A new company only appears on a fresh instance (empty state volume) or with `loggen identity --new`.
"""

from __future__ import annotations

import json
import logging
import os
import random
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger("loggen.identity")

# 3-letter onsets + 2/3-letter endings -> 5-6 letter brand stems. Six letters max keeps
# "<CODE>-WKS-001" within the 15-character NetBIOS limit.
_ONSETS = ["Vel", "Nor", "Kal", "Bri", "Cor", "Dra", "Fen", "Hal", "Lum", "Mar", "Ori", "Pax", "Qui", "Ser",
           "Tal", "Ven", "Zen", "Ard", "Cal", "Ely", "Gra", "Ner", "Sol", "Tor", "Val", "Bel", "Cyr", "Dex",
           "Hex", "Rho", "Ast", "Bor", "Kor", "Lyr", "Mon", "Nym", "Oct", "Pyr", "Syl", "Tem", "Ulm", "Vor"]
_ENDINGS = ["ix", "ara", "on", "is", "ent", "ium", "ova", "yx", "ex", "an", "era", "ia", "os", "ar", "eon",
            "ica", "ent", "ora", "ux", "ana", "ide", "ast", "ero"]
_SECTORS = ["Logistics", "Pharma", "Industries", "Systems", "Energy", "Financial", "Retail", "Biotech",
            "Manufacturing", "Insurance", "Group", "Technologies", "Healthcare", "Foods", "Aerospace",
            "Engineering", "Consulting", "Media", "Telecom", "Chemicals"]

FIELDS = ("name", "code", "slug", "domain", "netbios", "email_domain", "public_domain")


def generate(rng: random.Random | None = None) -> dict[str, str]:
    rng = rng or random.SystemRandom()
    stem = rng.choice(_ONSETS) + rng.choice(_ENDINGS)
    sector = rng.choice(_SECTORS)
    return derive(f"{stem} {sector}")


def derive(name: str, overrides: dict[str, Any] | None = None) -> dict[str, str]:
    """Build every identity field from a company name (explicit overrides win)."""
    words = re.findall(r"[A-Za-z0-9]+", name) or ["Company"]
    stem = words[0]
    code = stem.upper()[:6]
    slug = stem.lower()
    second = words[1].lower() if len(words) > 1 else "corp"
    ident = {
        "name": name.strip(),
        "code": code,
        "slug": slug,
        "domain": f"{slug}.local",
        "netbios": code,
        "email_domain": f"{slug}-{second}.com",
        "public_domain": f"{slug}-{second}.com",
    }
    for k, v in (overrides or {}).items():
        if k in FIELDS and v:
            ident[k] = str(v)
    return ident


def _write_atomic(path: Path, data: dict) -> bool:
    """Create `path` only if it does not exist yet. Returns False if another process won the race."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".identity-")
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
    try:
        os.link(tmp, path)  # atomic create-if-absent
        return True
    except FileExistsError:
        return False
    finally:
        os.unlink(tmp)


def load_or_create(state_dir: str | Path | None, force_new: bool = False) -> dict[str, str]:
    """Return the persisted random identity, creating it on first use."""
    if not state_dir:
        log.warning("no state directory configured: company identity will change on every start")
        return generate()
    path = Path(state_dir) / "identity.json"
    if force_new:
        path.unlink(missing_ok=True)
    for _ in range(3):
        if path.exists():
            try:
                data = json.loads(path.read_text())
                if all(data.get(k) for k in FIELDS):
                    return {k: data[k] for k in FIELDS}
                log.warning("%s is incomplete, generating a new identity", path)
            except (OSError, ValueError) as e:
                log.warning("cannot read %s (%s), generating a new identity", path, e)
            path.unlink(missing_ok=True)
        ident = generate()
        if _write_atomic(path, {**ident, "created": datetime.now(timezone.utc).isoformat()}):
            log.info("new company identity: %s (%s, %s) saved to %s", ident["name"], ident["netbios"],
                     ident["domain"], path)
            return ident
    raise OSError(f"could not create {path}")


def resolve(company_cfg: dict, state_dir: str | Path | None) -> dict[str, str]:
    """`company.name: random` -> persisted random identity; any other name -> derived from it."""
    name = str(company_cfg.get("name") or "random").strip()
    overrides = {k: company_cfg.get(k) for k in FIELDS if k != "name"}
    if name.lower() in ("random", "auto", ""):
        base = load_or_create(state_dir)
        return {**base, **{k: str(v) for k, v in overrides.items() if v}}
    return derive(name, overrides)


_TOKEN = re.compile(r"\{(name|CODE|code|slug|domain|netbios|email_domain|public_domain)\}")


def substitute(value: Any, ident: dict[str, str]) -> Any:
    """Replace {CODE}, {code}, {domain}... tokens anywhere in the inventory data."""
    if isinstance(value, str):
        table = {**ident, "CODE": ident["code"].upper(), "code": ident["code"].lower()}
        return _TOKEN.sub(lambda m: table[m.group(1)], value)
    if isinstance(value, dict):
        return {k: substitute(v, ident) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, ident) for v in value]
    return value
