"""Outputs: syslog (udp/tcp/tls), rotating files, stdout. Each runs as its own asyncio task."""

from __future__ import annotations

import asyncio
import fnmatch
import logging
import os
import socket
import ssl
import sys
from pathlib import Path
from typing import Any, Callable

from .config import ConfigError
from .events import FORMATTERS, Event

log = logging.getLogger("loggen.outputs")


class Output:
    kind = "base"

    def __init__(self, cfg: dict, source_defaults: Callable[[str, str], str]):
        self.name: str = cfg.get("name") or self.kind
        self.patterns: list[str] = list(cfg.get("sources") or ["*"])
        self.exclude: list[str] = list(cfg.get("exclude_sources") or [])
        self.format: str = cfg.get("format", "auto")
        if self.format != "auto" and self.format not in FORMATTERS:
            raise ConfigError(f"output {self.name}: unknown format {self.format}")
        self._source_default = source_defaults
        self.queue: asyncio.Queue[Event] = asyncio.Queue(maxsize=int(cfg.get("queue_size", 50_000)))
        self.sent = 0
        self.dropped = 0

    def accepts(self, source: str) -> bool:
        return any(fnmatch.fnmatch(source, p) for p in self.patterns) and not any(
            fnmatch.fnmatch(source, p) for p in self.exclude)

    def render(self, ev: Event) -> str:
        fmt = self.format if self.format != "auto" else self._source_default(ev.source, self.kind)
        return FORMATTERS[fmt](ev)

    def put(self, ev: Event) -> None:
        try:
            self.queue.put_nowait(ev)
        except asyncio.QueueFull:
            self.dropped += 1

    async def run(self) -> None:  # pragma: no cover - abstract
        raise NotImplementedError

    async def drain(self, timeout: float = 5.0) -> None:
        """Wait until the queue is empty (used by one-shot commands)."""
        try:
            await asyncio.wait_for(self.queue.join(), timeout)
        except asyncio.TimeoutError:
            log.warning("output %s: %d events not flushed before exit", self.name, self.queue.qsize())

    def stats(self) -> dict[str, Any]:
        return {"sent": self.sent, "dropped": self.dropped, "queued": self.queue.qsize()}


class StdoutOutput(Output):
    kind = "stdout"

    async def run(self) -> None:
        while True:
            ev = await self.queue.get()
            sys.stdout.write(self.render(ev) + "\n")
            sys.stdout.flush()
            self.sent += 1
            self.queue.task_done()


class FileOutput(Output):
    """Writes one file per source: <dir>/<path template>. Size-based rotation."""
    kind = "file"

    def __init__(self, cfg: dict, source_defaults):
        super().__init__(cfg, source_defaults)
        self.dir = Path(cfg.get("dir", "/var/log/loggen"))
        self.path_tmpl: str = cfg.get("path", "{source}.log")
        self.paths: dict[str, str] = dict(cfg.get("paths") or {})
        self.max_bytes = int(cfg.get("max_bytes", 100 * 1024 * 1024))
        self.backups = int(cfg.get("backups", 3))
        self._fd: dict[Path, int] = {}

    def _path(self, source: str) -> Path:
        rel = self.paths.get(source) or self.path_tmpl.format(source=source)
        return self.dir / rel

    def _open(self, p: Path) -> int:
        """O_APPEND fd, reopened when the file was rotated/removed by someone else.

        Every line is a single os.write() on an O_APPEND descriptor, so several processes
        (the generator and `loggen scenario` one-shots) can append to the same file without
        interleaving partial lines.
        """
        fd = self._fd.get(p)
        if fd is not None:
            try:
                if os.stat(p).st_ino == os.fstat(fd).st_ino:
                    return fd
            except FileNotFoundError:
                pass
            os.close(fd)
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        self._fd[p] = fd
        return fd

    def _close(self, p: Path) -> None:
        fd = self._fd.pop(p, None)
        if fd is not None:
            os.close(fd)

    def _rotate(self, p: Path) -> None:
        self._close(p)
        for i in range(self.backups - 1, 0, -1):
            src = p.with_name(f"{p.name}.{i}")
            if src.exists():
                os.replace(src, p.with_name(f"{p.name}.{i + 1}"))
        if self.backups > 0:
            os.replace(p, p.with_name(f"{p.name}.1"))
        else:
            p.unlink(missing_ok=True)

    def write(self, ev: Event) -> None:
        p = self._path(ev.source)
        fd = self._open(p)
        data = (self.render(ev).replace("\n", " ") + "\n").encode("utf-8", "replace")
        n = os.write(fd, data)
        while n < len(data):  # extremely rare short write (disk full / signal)
            n += os.write(fd, data[n:])
        self.sent += 1
        if self.max_bytes and os.fstat(fd).st_size >= self.max_bytes:
            self._rotate(p)

    def close(self) -> None:
        for p in list(self._fd):
            self._close(p)

    async def run(self) -> None:
        try:
            while True:
                ev = await self.queue.get()
                try:
                    self.write(ev)
                except OSError as e:
                    self.dropped += 1
                    log.error("output %s: write failed: %s", self.name, e)
                finally:
                    self.queue.task_done()
        finally:
            self.close()


class SyslogOutput(Output):
    kind = "syslog"

    def __init__(self, cfg: dict, source_defaults):
        super().__init__(cfg, source_defaults)
        self.host = str(cfg.get("host") or "")
        if not self.host:
            raise ConfigError(f"output {self.name}: host is required")
        self.port = int(cfg.get("port", 514))
        self.protocol = str(cfg.get("protocol", "tcp")).lower()
        if self.protocol not in ("udp", "tcp", "tls"):
            raise ConfigError(f"output {self.name}: protocol must be udp, tcp or tls")
        self.framing = cfg.get("framing", "newline")
        if self.framing not in ("newline", "octet"):
            raise ConfigError(f"output {self.name}: framing must be newline or octet")
        self.ca_file = cfg.get("ca_file")
        self.verify = bool(cfg.get("verify", True))
        self.max_udp = int(cfg.get("max_udp_size", 65000))
        self._writer: asyncio.StreamWriter | None = None
        self._udp: socket.socket | None = None
        self._addr: tuple | None = None

    def _frame(self, msg: str) -> bytes:
        b = msg.encode("utf-8", "replace")
        if self.protocol == "udp":
            return b[: self.max_udp]
        if self.framing == "octet":
            return str(len(b)).encode() + b" " + b
        return b.replace(b"\n", b" ") + b"\n"

    async def _connect(self) -> None:
        backoff = 1.0
        while True:
            try:
                if self.protocol == "udp":
                    infos = await asyncio.get_running_loop().getaddrinfo(self.host, self.port, type=socket.SOCK_DGRAM)
                    fam, _, _, _, addr = infos[0]
                    self._udp = socket.socket(fam, socket.SOCK_DGRAM)
                    self._udp.setblocking(False)
                    self._addr = addr
                else:
                    ctx = None
                    if self.protocol == "tls":
                        ctx = ssl.create_default_context(cafile=self.ca_file)
                        if not self.verify:
                            ctx.check_hostname = False
                            ctx.verify_mode = ssl.CERT_NONE
                    _, self._writer = await asyncio.wait_for(
                        asyncio.open_connection(self.host, self.port, ssl=ctx), timeout=10)
                log.info("output %s: connected to %s://%s:%d", self.name, self.protocol, self.host, self.port)
                return
            except (OSError, asyncio.TimeoutError, ssl.SSLError) as e:
                log.warning("output %s: cannot reach %s:%d (%s), retry in %.0fs",
                            self.name, self.host, self.port, e, backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30.0)

    async def _close(self) -> None:
        if self._writer:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except (OSError, ssl.SSLError):
                pass
        self._writer = None
        if self._udp:
            self._udp.close()
        self._udp = None

    async def run(self) -> None:
        await self._connect()
        pending: Event | None = None
        while True:
            ev = pending or await self.queue.get()
            pending = None
            data = self._frame(self.render(ev))
            try:
                if self.protocol == "udp":
                    try:
                        self._udp.sendto(data, self._addr)
                    except BlockingIOError:
                        await asyncio.sleep(0.01)
                        self._udp.sendto(data, self._addr)
                else:
                    self._writer.write(data)
                    if self._writer.transport.get_write_buffer_size() > 1 << 20 or self.queue.empty():
                        await self._writer.drain()
                self.sent += 1
                self.queue.task_done()
            except (OSError, ssl.SSLError, AttributeError) as e:
                log.warning("output %s: send failed (%s), reconnecting", self.name, e)
                pending = ev  # retry this event after reconnect
                await self._close()
                await self._connect()


OUTPUT_TYPES = {"stdout": StdoutOutput, "file": FileOutput, "syslog": SyslogOutput}


def build_outputs(cfgs: list[dict], source_defaults) -> list[Output]:
    outs: list[Output] = []
    for c in cfgs or []:
        if not isinstance(c, dict):
            raise ConfigError(f"invalid output entry: {c!r}")
        if c.get("enabled", True) in (False, "false", "no", 0):
            continue
        t = c.get("type")
        if t not in OUTPUT_TYPES:
            raise ConfigError(f"unknown output type {t!r} (expected one of {sorted(OUTPUT_TYPES)})")
        outs.append(OUTPUT_TYPES[t](c, source_defaults))
    return outs


class Dispatcher:
    """Fans events out to every output whose `sources` pattern matches."""

    def __init__(self, outputs: list[Output]):
        self.outputs = outputs
        self._routes: dict[str, list[Output]] = {}
        self.counts: dict[str, int] = {}

    def emit(self, ev: Event) -> None:
        routes = self._routes.get(ev.source)
        if routes is None:
            routes = self._routes[ev.source] = [o for o in self.outputs if o.accepts(ev.source)]
        self.counts[ev.source] = self.counts.get(ev.source, 0) + 1
        for o in routes:
            o.put(ev)

    async def drain(self, timeout: float = 10.0) -> None:
        await asyncio.gather(*(o.drain(timeout) for o in self.outputs))
