"""Event model and wire formats (RFC3164 / RFC5424 / raw PRI / plain line)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

FACILITIES = {
    "kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7,
    "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11, "local0": 16, "local1": 17, "local2": 18,
    "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}
SEVERITIES = {
    "emerg": 0, "alert": 1, "crit": 2, "err": 3, "error": 3, "warning": 4, "warn": 4,
    "notice": 5, "info": 6, "information": 6, "debug": 7,
}


@dataclass(slots=True)
class Event:
    source: str
    body: str
    ts: datetime
    host: str = "-"
    app: str | None = None
    pid: int | str | None = None
    facility: int = 1
    severity: int = 6

    @property
    def pri(self) -> int:
        return self.facility * 8 + self.severity


def _tag(ev: Event) -> str:
    if not ev.app:
        return ""
    return f"{ev.app}[{ev.pid}]: " if ev.pid not in (None, "") else f"{ev.app}: "


def rfc3164_ts(ts: datetime) -> str:
    return f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S}"


def fmt_line(ev: Event) -> str:
    """Classic /var/log/* line: 'Mmm dd HH:MM:SS host app[pid]: msg' (no PRI)."""
    return f"{rfc3164_ts(ev.ts)} {ev.host} {_tag(ev)}{ev.body}"


def _syslog_body(ev: Event) -> str:
    """auditd ENRICHED records carry a \x1d before the resolved names. The audisp-syslog plugin swaps the
    first one for a space before calling syslog(3); files keep it as is."""
    return ev.body.replace("\x1d", " ", 1)


def fmt_line_iso(ev: Event) -> str:
    """rsyslog default file line since Ubuntu 24.04 / Debian 12:
    '2026-01-12T11:15:58.792703+01:00 host app[pid]: msg' (RFC 3339, local offset)."""
    return f"{ev.ts.isoformat(timespec='microseconds')} {ev.host} {_tag(ev)}{ev.body}"


def fmt_rfc3164(ev: Event) -> str:
    return f"<{ev.pri}>{rfc3164_ts(ev.ts)} {ev.host} {_tag(ev)}{_syslog_body(ev)}"


def fmt_rfc5424(ev: Event) -> str:
    ts = ev.ts.isoformat(timespec="microseconds")
    if ts.endswith("+00:00"):
        ts = ts[:-6] + "Z"
    return f"<{ev.pri}>1 {ts} {ev.host or '-'} {ev.app or '-'} {ev.pid or '-'} - - {_syslog_body(ev)}"


def fmt_raw_pri(ev: Event) -> str:
    """'<PRI>message' with no header: what FortiGate and many appliances send."""
    return f"<{ev.pri}>{_syslog_body(ev)}"


def fmt_body(ev: Event) -> str:
    return ev.body


FORMATTERS = {
    "rfc3164": fmt_rfc3164,
    "rfc5424": fmt_rfc5424,
    "raw": fmt_raw_pri,
    "line": fmt_line,
    "line_iso": fmt_line_iso,
    "body": fmt_body,
}
