"""A tiny syslog receiver for local verification: one file per listening port.

  loggen sink --listen tcp:5514 --listen udp:5514 --dir /sink
"""

from __future__ import annotations

import asyncio
import logging
import re
from pathlib import Path

log = logging.getLogger("loggen.sink")
_OCTET = re.compile(rb"^(\d{1,6}) ")


class _Writer:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(path, "ab", buffering=1 << 16)

    def write(self, line: bytes) -> None:
        if line:
            self.fh.write(line.rstrip(b"\r\n") + b"\n")

    def flush(self) -> None:
        self.fh.flush()


async def _handle_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, out: _Writer) -> None:
    buf = b""
    try:
        while data := await reader.read(65536):
            buf += data
            while buf:
                m = _OCTET.match(buf)
                if m:  # RFC6587 octet counting
                    n = int(m.group(1))
                    start = m.end()
                    if len(buf) < start + n:
                        break
                    out.write(buf[start:start + n])
                    buf = buf[start + n:]
                    continue
                i = buf.find(b"\n")
                if i < 0:
                    break
                out.write(buf[:i])
                buf = buf[i + 1:]
        out.write(buf)
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, out: _Writer):
        self.out = out

    def datagram_received(self, data: bytes, addr) -> None:
        self.out.write(data)


async def serve(listens: list[str], directory: str) -> None:
    d = Path(directory)
    loop = asyncio.get_running_loop()
    writers: list[_Writer] = []
    servers = []
    for spec in listens:
        proto, _, port = spec.partition(":")
        port_i = int(port)
        w = _Writer(d / f"{proto}-{port_i}.log")
        writers.append(w)
        if proto == "tcp":
            servers.append(await asyncio.start_server(lambda r, wr, w=w: _handle_tcp(r, wr, w), "0.0.0.0", port_i))
        elif proto == "udp":
            await loop.create_datagram_endpoint(lambda w=w: _Udp(w), local_addr=("0.0.0.0", port_i))
        else:
            raise ValueError(f"bad listen spec {spec!r} (want tcp:PORT or udp:PORT)")
        log.info("sink listening on %s/%d -> %s", proto, port_i, w.fh.name)
    try:
        while True:
            await asyncio.sleep(1)
            for w in writers:
                w.flush()
    finally:
        for w in writers:
            w.flush()
