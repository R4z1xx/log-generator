"""TLS / SMB2 framing in generated PCAPs: well-formed enough for Suricata to parse."""
import random
import struct
from collections import defaultdict

from loggen import protocols
from loggen.pcapgen import FlowBuilder, _csum, benign_pcap, build_from_spec


def _packets(fb, tmp_path):
    data = fb.write(tmp_path / "t.pcap").read_bytes()
    off = 24
    while off < len(data):
        _, _, incl, _ = struct.unpack("<IIII", data[off:off + 16])
        ip = data[off + 30: off + 16 + incl]
        assert _csum(ip[:20]) == 0
        l4 = ip[20:]
        assert _csum(ip[12:20] + struct.pack("!BBH", 0, ip[9], len(l4)) + l4) == 0
        yield ip, l4
        off += 16 + incl


def _streams(fb, tmp_path):
    """Concatenated TCP payload per direction, keyed (sport, dport)."""
    out = defaultdict(bytes)
    for ip, l4 in _packets(fb, tmp_path):
        if ip[9] == 6:
            sport, dport = struct.unpack("!HH", l4[:4])
            out[(sport, dport)] += l4[(l4[12] >> 4) * 4:]
    return out


def _smb_msgs(stream):
    msgs, off = [], 0
    while off < len(stream):
        assert stream[off] == 0
        n = int.from_bytes(stream[off + 1:off + 4], "big")
        m = stream[off + 4: off + 4 + n]
        assert m[:4] == b"\xfeSMB" and struct.unpack("<H", m[4:6])[0] == 64
        status, cmd = struct.unpack("<IH", m[8:14])
        tree_id, session_id = struct.unpack("<IQ", m[36:48])
        msgs.append((cmd, status, tree_id, session_id))
        off += 4 + n
    assert off == len(stream)
    return msgs


def test_tls_client_hello(tmp_path):
    fb = FlowBuilder(random.Random(1))
    fb.tls("10.0.0.5", "203.0.113.7", "portal.example.test", exchanges=2)
    streams = _streams(fb, tmp_path)
    client = next(v for (s, d), v in streams.items() if d == 443)
    server = next(v for (s, d), v in streams.items() if s == 443)
    assert client[0] == 0x16 and client[5] == 0x01            # handshake record / ClientHello
    assert struct.unpack("!H", client[3:5])[0] + 5 <= len(client)
    assert b"portal.example.test" in client                    # SNI
    assert server[0] == 0x16 and server[5] == 0x02            # ServerHello
    # every record in both directions is length-consistent
    for stream in (client, server):
        off = 0
        while off < len(stream):
            assert stream[off] in (0x14, 0x16, 0x17) and stream[off + 1] == 0x03
            off += 5 + struct.unpack("!H", stream[off + 3:off + 5])[0]
        assert off == len(stream)


def test_tls_profiles_differ():
    a, _ = protocols.tls_client_hello("x.test", random.Random(1), "browser")
    b, _ = protocols.tls_client_hello("x.test", random.Random(1), "tool")
    assert a[43:] != b[43:]  # cipher list / extensions differ -> different JA3


def test_smb_session_success(tmp_path):
    fb = FlowBuilder(random.Random(2))
    fb.smb("10.0.0.5", "10.0.0.20", "jdoe", "CORP", "WKS-01", "FS01", "corp.local", share="Shared",
           files=[{"name": "report.docx", "size": 150_000}], action="write", pipes=["srvsvc"])
    streams = _streams(fb, tmp_path)
    req = _smb_msgs(next(v for (s, d), v in streams.items() if d == 445))
    resp = _smb_msgs(next(v for (s, d), v in streams.items() if s == 445))
    assert len(req) == len(resp)
    P = protocols
    assert [m[0] for m in req] == [P.NEGOTIATE, P.SESSION_SETUP, P.SESSION_SETUP,
                                   P.TREE_CONNECT, P.CREATE, P.CLOSE, P.TREE_DISCONNECT,
                                   P.TREE_CONNECT, P.CREATE, P.WRITE, P.WRITE, P.WRITE, P.CLOSE, P.TREE_DISCONNECT, P.LOGOFF]
    assert resp[1][1] == P.STATUS_MORE_PROCESSING_REQUIRED and resp[2][1] == P.STATUS_SUCCESS
    tc = [r for r in resp if r[0] == P.TREE_CONNECT]
    assert all(r[2] for r in tc)                                # server assigns a tree id in the response
    nxt = resp.index(tc[0]) + 1
    assert req[nxt][2] == tc[0][2]                              # client uses it on the next request
    assert all(m[2] == 0 for m in req if m[0] == P.TREE_CONNECT)   # not known yet when requesting
    assert all(r[3] for r in req[1:])                           # session id set after negotiate
    raw = b"".join(streams.values())
    assert b"NTLMSSP\x00" in raw and "\\\\FS01\\Shared".encode("utf-16-le") in raw


def test_smb_spray_one_session_per_user(tmp_path):
    fb = build_from_spec([{"kind": "smb", "src": "10.0.0.5", "dst": "10.0.0.10", "user": ["a", "b", "c"],
                           "domain": "CORP", "workstation": "WKS-01", "server_name": "DC01",
                           "dns_domain": "corp.local", "success": False}], random.Random(3))
    streams = _streams(fb, tmp_path)
    resps = [_smb_msgs(v) for (s, d), v in streams.items() if s == 445]
    assert len(resps) == 3
    assert all(r[-1][1] == protocols.STATUS_LOGON_FAILURE for r in resps)


def test_benign_pcap_mix(inv, app):
    fb = benign_pcap(inv, app.renderer.helpers, random.Random(4), flows=60)
    dports = {struct.unpack("!H", p[1][36:38])[0] for p in fb.packets if p[1][23] == 6}
    assert {443, 445} <= dports
