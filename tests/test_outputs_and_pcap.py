import asyncio
import struct
from datetime import datetime, timezone

from loggen.events import Event
from loggen.outputs import Dispatcher, FileOutput, SyslogOutput
from loggen.pcapgen import FlowBuilder, _csum
from loggen.sink import serve


def _ev(i=0, source="linux_auth"):
    return Event(source=source, body=f"hello {i}", ts=datetime.now(timezone.utc), host="h1", app="sshd", pid=42,
                 facility=10, severity=6)


def test_tcp_syslog_roundtrip_with_sink(tmp_path):
    async def go():
        port = 25514
        srv = asyncio.create_task(serve([f"tcp:{port}"], str(tmp_path)))
        await asyncio.sleep(0.3)
        outs = [SyslogOutput({"name": "s", "host": "127.0.0.1", "port": port, "protocol": "tcp", "framing": "octet"},
                             lambda s, k: "rfc3164")]
        d = Dispatcher(outs)
        t = asyncio.create_task(outs[0].run())
        for i in range(100):
            d.emit(_ev(i))
        await d.drain(5)
        await asyncio.sleep(1.5)
        t.cancel()
        srv.cancel()
        await asyncio.gather(t, srv, return_exceptions=True)
    asyncio.run(go())
    lines = (tmp_path / "tcp-25514.log").read_text().splitlines()
    assert len(lines) == 100
    assert lines[0].startswith("<86>") and lines[0].endswith("h1 sshd[42]: hello 0")


def test_file_output_rotation(tmp_path):
    fo = FileOutput({"dir": str(tmp_path), "max_bytes": 200, "backups": 2}, lambda s, k: "body")
    for i in range(50):
        fo.write(_ev(i))
    assert (tmp_path / "linux_auth.log.1").exists() and (tmp_path / "linux_auth.log.2").exists()
    assert not (tmp_path / "linux_auth.log.3").exists()


def test_routing(tmp_path):
    fo = FileOutput({"dir": str(tmp_path), "sources": ["windows_*"]}, lambda s, k: "body")
    assert fo.accepts("windows_sysmon") and not fo.accepts("fortigate")


def test_pcap_valid_checksums(tmp_path):
    fb = FlowBuilder()
    fb.http("10.0.0.5", "203.0.113.7", "example.test", "/x", ua="curl/8.0")
    fb.dns("10.0.0.5", "10.0.0.1", "example.test", "203.0.113.7")
    p = fb.write(tmp_path / "a.pcap")
    data = p.read_bytes()
    assert struct.unpack("<I", data[:4])[0] == 0xA1B2C3D4
    off, n = 24, 0
    while off < len(data):
        _, _, incl, _ = struct.unpack("<IIII", data[off:off + 16])
        pkt = data[off + 16: off + 16 + incl]
        ip = pkt[14:]
        assert _csum(ip[:20]) == 0                      # IPv4 header checksum
        proto, src, dst = ip[9], ip[12:16], ip[16:20]
        l4 = ip[20:]
        pseudo = src + dst + struct.pack("!BBH", 0, proto, len(l4))
        assert _csum(pseudo + l4) == 0                  # TCP/UDP checksum
        off += 16 + incl
        n += 1
    assert n == len(fb.packets) > 10
