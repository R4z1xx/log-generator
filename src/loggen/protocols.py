"""Application-layer payloads for synthetic PCAPs: TLS 1.3 handshakes and SMB2 sessions with NTLM auth.

Only what network monitors parse is reproduced (record/message framing, SNI, cipher lists, SMB2
commands, NTLMSSP identity fields). Cryptographic material (randoms, key shares, NTLM responses,
encrypted records) is random filler: nothing here is decryptable or reusable as a credential.
"""

from __future__ import annotations

import random
import struct
import time

# ============================================================================ TLS

# Cipher suites / extensions by client profile -> distinct JA3 fingerprints in Suricata.
TLS_PROFILES = {
    "browser": {
        "ciphers": [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014,
                    0x009C, 0x009D, 0x002F, 0x0035],
        "groups": [0x001D, 0x0017, 0x0018],
        "alpn": [b"h2", b"http/1.1"],
    },
    "windows": {  # schannel-like ordering (Office, PowerShell, .NET)
        "ciphers": [0x1302, 0x1301, 0xC02C, 0xC02B, 0xC030, 0xC02F, 0xC024, 0xC023, 0xC028, 0xC027, 0xC00A,
                    0xC009, 0xC014, 0xC013, 0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F],
        "groups": [0x001D, 0x0017, 0x0018],
        "alpn": [b"http/1.1"],
    },
    "tool": {  # minimal client (scripts, implants): short list, no ALPN
        "ciphers": [0x1301, 0x1302, 0xC02F, 0xC030],
        "groups": [0x001D],
        "alpn": [],
    },
}


def _vec(data: bytes, size: int) -> bytes:
    return len(data).to_bytes(size, "big") + data


def _ext(etype: int, data: bytes) -> bytes:
    return struct.pack("!HH", etype, len(data)) + data


def _record(ctype: int, body: bytes) -> bytes:
    return struct.pack("!BHH", ctype, 0x0303, len(body)) + body


def _handshake(htype: int, body: bytes) -> bytes:
    return bytes([htype]) + len(body).to_bytes(3, "big") + body


def tls_client_hello(sni: str, rng: random.Random, profile: str = "browser") -> tuple[bytes, bytes]:
    p = TLS_PROFILES.get(profile, TLS_PROFILES["browser"])
    session_id = rng.randbytes(32)
    exts = [
        _ext(0x0000, _vec(b"\x00" + _vec(sni.encode(), 2), 2)),                 # server_name
        _ext(0x000A, _vec(b"".join(struct.pack("!H", g) for g in p["groups"]), 2)),  # supported_groups
        _ext(0x000B, b"\x01\x00"),                                              # ec_point_formats
        _ext(0x000D, _vec(struct.pack("!8H", 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601), 2)),
    ]
    if p["alpn"]:
        exts.append(_ext(0x0010, _vec(b"".join(_vec(a, 1) for a in p["alpn"]), 2)))
    exts += [
        _ext(0x002B, _vec(struct.pack("!HH", 0x0304, 0x0303), 1)),              # supported_versions
        _ext(0x0033, _vec(struct.pack("!HH", 0x001D, 32) + rng.randbytes(32), 2)),  # key_share x25519
    ]
    body = (struct.pack("!H", 0x0303) + rng.randbytes(32) + _vec(session_id, 1)
            + _vec(b"".join(struct.pack("!H", c) for c in p["ciphers"]), 2)
            + b"\x01\x00" + _vec(b"".join(exts), 2))
    return _record(0x16, _handshake(0x01, body)), session_id


def tls_server_flight(session_id: bytes, rng: random.Random, cipher: int = 0x1301) -> bytes:
    exts = _ext(0x002B, struct.pack("!H", 0x0304)) + _ext(0x0033, struct.pack("!HH", 0x001D, 32) + rng.randbytes(32))
    sh = struct.pack("!H", 0x0303) + rng.randbytes(32) + _vec(session_id, 1) + struct.pack("!HB", cipher, 0) + _vec(exts, 2)
    return (_record(0x16, _handshake(0x02, sh))
            + _record(0x14, b"\x01")                                  # change_cipher_spec (compat)
            + _record(0x17, rng.randbytes(rng.randint(2500, 4200))))  # encrypted cert/finished


def tls_app_data(rng: random.Random, lo: int, hi: int) -> bytes:
    return _record(0x17, rng.randbytes(rng.randint(lo, hi)))


# ============================================================================ NTLM / SPNEGO

NTLM_OID = bytes.fromhex("060a2b06010401823702020a")
SPNEGO_OID = bytes.fromhex("06062b0601050502")
NTLM_FLAGS = 0xE2888215


def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = b"\x81" + bytes([n])
    else:
        ln = b"\x82" + n.to_bytes(2, "big")
    return bytes([tag]) + ln + body


def _u16(s: str) -> bytes:
    return s.encode("utf-16-le")


_VERSION = bytes([10, 0]) + struct.pack("<H", 19041) + b"\x00\x00\x00\x0f"  # Windows 10 build 19041, NTLM rev 15


def ntlm_negotiate() -> bytes:
    return b"NTLMSSP\x00" + struct.pack("<II", 1, NTLM_FLAGS) + b"\x00" * 16 + _VERSION


def ntlm_challenge(rng: random.Random, nb_domain: str, nb_computer: str, dns_domain: str, dns_computer: str) -> bytes:
    def av(t, v):
        return struct.pack("<HH", t, len(v)) + v
    filetime = int((time.time() + 11644473600) * 10_000_000)
    info = (av(2, _u16(nb_domain)) + av(1, _u16(nb_computer)) + av(4, _u16(dns_domain)) + av(3, _u16(dns_computer))
            + av(5, _u16(dns_domain)) + av(7, struct.pack("<Q", filetime)) + av(0, b""))
    target = _u16(nb_domain)
    off = 56
    return (b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", len(target), len(target), off)
            + struct.pack("<I", NTLM_FLAGS) + rng.randbytes(8) + b"\x00" * 8
            + struct.pack("<HHI", len(info), len(info), off + len(target)) + _VERSION + target + info)


def ntlm_authenticate(rng: random.Random, user: str, domain: str, workstation: str) -> bytes:
    """NTLMv2 AUTHENTICATE message. The responses are random bytes (format only, not a real proof)."""
    fields = [rng.randbytes(24),                     # LmChallengeResponse
              rng.randbytes(16) + rng.randbytes(rng.randint(120, 200)),  # NtChallengeResponse (NTProofStr+blob)
              _u16(domain), _u16(user), _u16(workstation),
              rng.randbytes(16)]                     # EncryptedRandomSessionKey
    off = 88  # 8 sig + 4 type + 6*8 secbufs + 4 flags + 8 version + 16 MIC
    head, payload = b"", b""
    for f in fields:
        head += struct.pack("<HHI", len(f), len(f), off + len(payload))
        payload += f
    return (b"NTLMSSP\x00" + struct.pack("<I", 3) + head + struct.pack("<I", NTLM_FLAGS) + _VERSION
            + rng.randbytes(16) + payload)


def spnego_init(mech_token: bytes) -> bytes:
    inner = _der(0x30, _der(0xA0, _der(0x30, NTLM_OID)) + _der(0xA2, _der(0x04, mech_token)))
    return _der(0x60, SPNEGO_OID + _der(0xA0, inner))


def spnego_resp(state: int | None = None, token: bytes | None = None, mech: bool = False) -> bytes:
    body = b""
    if state is not None:
        body += _der(0xA0, _der(0x0A, bytes([state])))   # 0 accept-completed, 1 accept-incomplete, 2 reject
    if mech:
        body += _der(0xA1, NTLM_OID)
    if token is not None:
        body += _der(0xA2, _der(0x04, token))
    return _der(0xA1, _der(0x30, body))


# ============================================================================ SMB2

STATUS_SUCCESS = 0x00000000
STATUS_MORE_PROCESSING_REQUIRED = 0xC0000016
STATUS_LOGON_FAILURE = 0xC000006D

NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT, CREATE, CLOSE, READ, WRITE = 0, 1, 2, 3, 4, 5, 6, 8, 9


class SMB2Session:
    """Builds matching request/response pairs for one SMB2 (dialect 3.0.2) connection."""

    def __init__(self, rng: random.Random):
        self.rng = rng
        self.msg_id = 0
        self.session_id = 0
        self.tree_id = 0
        self.pid = rng.randint(0x100, 0xFFFF)

    def _hdr(self, cmd: int, status: int = 0, response: bool = False) -> bytes:
        flags = 0x1 if response else 0x0
        credit = 1 if response else 31
        return (b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 1, status, cmd, credit, flags, 0, self.msg_id,
                                         self.pid, self.tree_id, self.session_id) + b"\x00" * 16)

    @staticmethod
    def _nb(msg: bytes) -> bytes:  # NetBIOS session service framing
        return b"\x00" + len(msg).to_bytes(3, "big") + msg

    def pair(self, cmd: int, req_body: bytes, resp_body: bytes, status: int = 0) -> tuple[bytes, bytes]:
        req = self._nb(self._hdr(cmd) + req_body)
        resp = self._nb(self._hdr(cmd, status, response=True) + resp_body)
        self.msg_id += 1
        return req, resp

    # ---- commands
    def negotiate(self) -> tuple[bytes, bytes]:
        dialects = [0x0202, 0x0210, 0x0300, 0x0302]
        req = (struct.pack("<HHHHI", 36, len(dialects), 1, 0, 0x7F) + self.rng.randbytes(16) + b"\x00" * 8
               + b"".join(struct.pack("<H", d) for d in dialects))
        blob = b""  # servers may send a negTokenInit hint here; an empty buffer is valid
        now = int((time.time() + 11644473600) * 10_000_000)
        resp = (struct.pack("<HHHH", 65, 1, 0x0302, 0) + self.rng.randbytes(16)
                + struct.pack("<IIIIQQHHI", 0x2F, 8388608, 8388608, 8388608, now, 0, 128, len(blob), 0) + blob)
        return self.pair(NEGOTIATE, req, resp)

    def session_setup(self, token: bytes, resp_token: bytes | None, status: int) -> tuple[bytes, bytes]:
        req = struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 88, len(token), 0) + token
        rt = resp_token or b""
        resp = struct.pack("<HHHH", 9, 0, 72 if rt else 0, len(rt)) + rt
        return self.pair(SESSION_SETUP, req, resp, status)

    def tree_connect(self, path: str, ipc: bool = False) -> tuple[bytes, bytes]:
        p = _u16(path)
        req = struct.pack("<HHHH", 9, 0, 72, len(p)) + p
        resp = struct.pack("<HBBIII", 16, 2 if ipc else 1, 0, 0x30 if not ipc else 0, 0, 0x1F01FF)
        self.tree_id = 0  # TreeId is not yet known in a TREE_CONNECT request
        hreq = self._nb(self._hdr(TREE_CONNECT) + req)
        self.tree_id = self.rng.randint(1, 0xFFFF)  # assigned by the server in the response header
        hresp = self._nb(self._hdr(TREE_CONNECT, 0, response=True) + resp)
        self.msg_id += 1
        return hreq, hresp

    def create(self, name: str, write: bool, file_id: bytes, size: int = 0, pipe: bool = False) -> tuple[bytes, bytes]:
        n = _u16(name)
        access = 0x0012019F if write else 0x00120089
        disposition = 5 if write and not pipe else 1   # OVERWRITE_IF / OPEN
        options = 0x40 if not pipe else 0
        req = (struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, access, 0x80, 7, disposition, options,
                           120, len(n), 0, 0) + n)
        ft = int((time.time() + 11644473600) * 10_000_000)
        resp = (struct.pack("<HBBIQQQQQQII", 89, 0, 0, 2 if write and not pipe else 1, ft, ft, ft, ft, size, size,
                            0x80, 0) + file_id + struct.pack("<II", 0, 0) + b"\x00")
        return self.pair(CREATE, req, resp)

    def write(self, file_id: bytes, data: bytes, offset: int = 0) -> tuple[bytes, bytes]:
        req = struct.pack("<HHIQ", 49, 112, len(data), offset) + file_id + struct.pack("<IIHHI", 0, 0, 0, 0, 0) + data
        resp = struct.pack("<HHIIHH", 17, 0, len(data), 0, 0, 0) + b"\x00"
        return self.pair(WRITE, req, resp)

    def read(self, file_id: bytes, data: bytes, offset: int = 0) -> tuple[bytes, bytes]:
        req = (struct.pack("<HBBIQ", 49, 0, 0, len(data), offset) + file_id
               + struct.pack("<IIIHH", 0, 0, 0, 0, 0) + b"\x00")
        resp = struct.pack("<HBBIII", 17, 80, 0, len(data), 0, 0) + data
        return self.pair(READ, req, resp)

    def close(self, file_id: bytes) -> tuple[bytes, bytes]:
        req = struct.pack("<HHI", 24, 0, 0) + file_id
        resp = struct.pack("<HHIQQQQQQI", 60, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        return self.pair(CLOSE, req, resp)

    def tree_disconnect(self) -> tuple[bytes, bytes]:
        r = self.pair(TREE_DISCONNECT, struct.pack("<HH", 4, 0), struct.pack("<HH", 4, 0))
        self.tree_id = 0
        return r

    def logoff(self) -> tuple[bytes, bytes]:
        return self.pair(LOGOFF, struct.pack("<HH", 4, 0), struct.pack("<HH", 4, 0))
