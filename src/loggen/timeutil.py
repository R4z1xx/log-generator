"""Format-preserving timestamp parsing and shifting."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

# 2021-03-01T19:38:43.046069000Z | 2021-03-01 19:38:43.043 | 2020-08-07T14:32:25.358Z | ...+02:00
TS_RE = re.compile(
    r"(?P<date>\d{4}-\d{2}-\d{2})(?P<sep>[T ])(?P<time>\d{2}:\d{2}:\d{2})"
    r"(?P<frac>\.\d{1,9})?(?P<zone>Z|[+-]\d{2}:?\d{2})?(?![\d])"
)


def parse_iso(s: str) -> datetime | None:
    """Parse ISO-ish timestamps (up to 9 fractional digits). Naive values are treated as UTC."""
    m = TS_RE.search(s or "")
    if not m:
        return None
    return _from_match(m)


def _from_match(m: re.Match) -> datetime | None:
    frac = (m.group("frac") or ".0")[1:]
    micro = int((frac + "000000")[:6])
    zone = m.group("zone")
    try:
        dt = datetime.strptime(f"{m.group('date')} {m.group('time')}", "%Y-%m-%d %H:%M:%S").replace(microsecond=micro)
    except ValueError:
        return None
    if zone and zone != "Z":
        z = zone.replace(":", "")
        offset = timedelta(hours=int(z[1:3]), minutes=int(z[3:5]))
        dt = dt.replace(tzinfo=timezone(offset if z[0] == "+" else -offset))
    else:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _format_like(m: re.Match, dt: datetime) -> str:
    out = dt.strftime("%Y-%m-%d") + m.group("sep") + dt.strftime("%H:%M:%S")
    frac = m.group("frac")
    if frac:
        digits = len(frac) - 1
        f = f"{dt.microsecond:06d}"
        # shifts are microsecond-aligned, so sub-microsecond digits are carried over unchanged
        out += "." + (f + frac[7:]) if digits > 6 else "." + f[:digits]
    if m.group("zone"):
        out += m.group("zone")
    return out


def shift_text(text: str, delta: timedelta) -> str:
    """Shift every ISO-like timestamp in `text` by `delta`, keeping each one's exact format."""
    def repl(m: re.Match) -> str:
        dt = _from_match(m)
        if dt is None:
            return m.group(0)
        return _format_like(m, dt + delta)

    return TS_RE.sub(repl, text)
