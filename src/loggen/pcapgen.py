"""Minimal, dependency-free PCAP builder for IDS replay (Ethernet/IPv4/TCP/UDP, valid checksums).

Generated flows use inventory IPs so Suricata output correlates with the other log sources.
"""

from __future__ import annotations

import ipaddress
import os
import random
import struct
import time
from pathlib import Path
from typing import Iterable

from . import protocols

Packet = tuple[float, bytes]


def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _mac(ip: str) -> bytes:
    # stable locally-administered MAC per IP
    return bytes([0x02, 0x42]) + ipaddress.ip_address(ip).packed


def _ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int, ttl: int = 64) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident & 0xFFFF, 0x4000, ttl, proto, 0,
                      ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed)
    hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
    return hdr + payload


def _eth(src_ip: str, dst_ip: str, ip_packet: bytes) -> bytes:
    return _mac(dst_ip) + _mac(src_ip) + b"\x08\x00" + ip_packet


def _tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 64240, 0, 0)
    pseudo = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    c = _csum(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", c) + hdr[18:] + payload


def _udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    hdr = struct.pack("!HHHH", sport, dport, length, 0)
    pseudo = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed + struct.pack("!BBH", 0, 17, length)
    c = _csum(pseudo + hdr + payload) or 0xFFFF
    return hdr[:6] + struct.pack("!H", c) + payload


FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


class FlowBuilder:
    def __init__(self, rng: random.Random | None = None, start: float | None = None):
        self.rng = rng or random.Random()
        self.t = start if start is not None else time.time()
        self.packets: list[Packet] = []
        self._ident = self.rng.randint(1, 60000)

    def _tick(self, lo: float = 0.0005, hi: float = 0.02) -> float:
        self.t += self.rng.uniform(lo, hi)
        return self.t

    def _add(self, src: str, dst: str, proto: int, l4: bytes) -> None:
        self._ident += 1
        self.packets.append((self._tick(), _eth(src, dst, _ipv4(src, dst, proto, l4, self._ident))))

    def tcp_session(self, src: str, dst: str, dport: int, client: Iterable[bytes], server: Iterable[bytes],
                    sport: int | None = None, mss: int = 1400) -> None:
        sport = sport or self.rng.randint(49152, 65535)
        cseq, sseq = self.rng.getrandbits(32), self.rng.getrandbits(32)
        self._add(src, dst, 6, _tcp(src, dst, sport, dport, cseq, 0, SYN))
        self._add(dst, src, 6, _tcp(dst, src, dport, sport, sseq, cseq + 1, SYN | ACK))
        cseq += 1
        sseq += 1
        self._add(src, dst, 6, _tcp(src, dst, sport, dport, cseq, sseq, ACK))
        def send(a, b, ap, bp, seq, ack, data):
            """Segment `data` from a to b; b ACKs every 2nd segment (delayed ACK) so the
            bytes in flight never exceed the advertised window, plus a final ACK."""
            n = 0
            for i in range(0, len(data), mss):
                chunk = data[i:i + mss]
                self._add(a, b, 6, _tcp(a, b, ap, bp, seq, ack, PSH | ACK, chunk))
                seq += len(chunk)
                n += 1
                if n % 2 == 0 or i + mss >= len(data):
                    self._add(b, a, 6, _tcp(b, a, bp, ap, ack, seq, ACK))
            return seq

        for c_data, s_data in zip(list(client), list(server) + [b""] * 64):
            cseq = send(src, dst, sport, dport, cseq, sseq, c_data)
            sseq = send(dst, src, dport, sport, sseq, cseq, s_data)
        self._add(src, dst, 6, _tcp(src, dst, sport, dport, cseq, sseq, FIN | ACK))
        self._add(dst, src, 6, _tcp(dst, src, dport, sport, sseq, cseq + 1, FIN | ACK))
        self._add(src, dst, 6, _tcp(src, dst, sport, dport, cseq + 1, sseq + 1, ACK))
        self._tick(0.05, 0.3)

    def http(self, src: str, dst: str, host: str, uri: str = "/", ua: str = "Mozilla/5.0", method: str = "GET",
             status: int = 200, body: bytes | str = b"", content_type: str = "text/html", port: int = 80,
             req_body: bytes | str = b"") -> None:
        body = body.encode() if isinstance(body, str) else body
        req_body = req_body.encode() if isinstance(req_body, str) else req_body
        req = (f"{method} {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\n"
               + (f"Content-Length: {len(req_body)}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                  if req_body else "")
               + "Connection: close\r\n\r\n").encode() + req_body
        reason = {200: "OK", 301: "Moved Permanently", 403: "Forbidden", 404: "Not Found", 500: "Internal Server Error"}
        resp = (f"HTTP/1.1 {status} {reason.get(status, 'OK')}\r\nServer: nginx\r\nContent-Type: {content_type}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
        self.tcp_session(src, dst, port, [req], [resp])

    def dns(self, src: str, server: str, qname: str, answer: str | None = None, qtype: int = 1) -> None:
        txid = self.rng.getrandbits(16)
        sport = self.rng.randint(49152, 65535)
        q = b"".join(bytes([len(p)]) + p.encode() for p in qname.strip(".").split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
        query = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + q
        self._add(src, server, 17, _udp(src, server, sport, 53, query))
        if answer:
            ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + ipaddress.ip_address(answer).packed
            resp = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + q + ans
        else:
            resp = struct.pack("!HHHHHH", txid, 0x8183, 1, 0, 0, 0) + q  # NXDOMAIN
        self._add(server, src, 17, _udp(server, src, 53, sport, resp))

    def syn_scan(self, src: str, dst: str, ports: Iterable[int], open_ports: Iterable[int] = ()) -> None:
        opened = set(open_ports)
        sport = self.rng.randint(40000, 65000)
        for p in ports:
            seq = self.rng.getrandbits(32)
            self._add(src, dst, 6, _tcp(src, dst, sport, p, seq, 0, SYN))
            if p in opened:
                s = self.rng.getrandbits(32)
                self._add(dst, src, 6, _tcp(dst, src, p, sport, s, seq + 1, SYN | ACK))
                self._add(src, dst, 6, _tcp(src, dst, sport, p, seq + 1, 0, RST))
            else:
                self._add(dst, src, 6, _tcp(dst, src, p, sport, 0, seq + 1, RST | ACK))

    def tls(self, src: str, dst: str, sni: str, port: int = 443, profile: str = "browser",
            exchanges: int | None = None, up: tuple[int, int] = (300, 1500), down: tuple[int, int] = (800, 16000)) -> None:
        """TLS 1.3 session: ClientHello (SNI, profile-specific ciphers -> JA3), ServerHello, encrypted records."""
        hello, sid = protocols.tls_client_hello(sni, self.rng, profile)
        client = [hello]
        server = [protocols.tls_server_flight(sid, self.rng)]
        for _ in range(exchanges if exchanges is not None else self.rng.randint(1, 4)):
            client.append(protocols.tls_app_data(self.rng, *up))
            server.append(protocols.tls_app_data(self.rng, *down))
        self.tcp_session(src, dst, port, client, server)

    def smb(self, src: str, dst: str, user: str, domain: str, workstation: str, server_name: str,
            dns_domain: str, share: str = "Shared", files: list | None = None, action: str = "read",
            success: bool = True, pipes: list | None = None) -> None:
        """SMB2 session: negotiate, NTLM (SPNEGO) auth, tree connect, file create/read|write/close."""
        rng = self.rng
        s = protocols.SMB2Session(rng)
        pairs = [s.negotiate()]
        s.session_id = rng.getrandbits(63) | 1
        challenge = protocols.ntlm_challenge(rng, domain.upper(), server_name.upper(), dns_domain,
                                             f"{server_name.lower()}.{dns_domain}")
        pairs.append(s.session_setup(protocols.spnego_init(protocols.ntlm_negotiate()),
                                     protocols.spnego_resp(1, challenge, mech=True),
                                     protocols.STATUS_MORE_PROCESSING_REQUIRED))
        auth = protocols.spnego_resp(None, protocols.ntlm_authenticate(rng, user, domain.upper(), workstation.upper()))
        if not success:
            pairs.append(s.session_setup(auth, None, protocols.STATUS_LOGON_FAILURE))
            self.tcp_session(src, dst, 445, [c for c, _ in pairs], [r for _, r in pairs])
            return
        pairs.append(s.session_setup(auth, protocols.spnego_resp(0), protocols.STATUS_SUCCESS))
        for pipe in pipes or []:
            pairs.append(s.tree_connect(f"\\\\{server_name}\\IPC$", ipc=True))
            fid = rng.randbytes(16)
            pairs.append(s.create(pipe, write=True, file_id=fid, pipe=True))
            pairs.append(s.close(fid))
            pairs.append(s.tree_disconnect())
        if files:
            pairs.append(s.tree_connect(f"\\\\{server_name}\\{share}"))
            for f in files:
                name, size = (f, rng.randint(20_000, 900_000)) if isinstance(f, str) else (f["name"], int(f["size"]))
                size = min(size, 2 * 1024 * 1024)  # keep PCAPs small; content is random filler
                fid = rng.randbytes(16)
                pairs.append(s.create(name, write=(action == "write"), file_id=fid, size=size))
                for off in range(0, size, 65536):  # whole file, in 64 KiB READ/WRITE operations
                    chunk = rng.randbytes(min(65536, size - off))
                    pairs.append(s.write(fid, chunk, off) if action == "write" else s.read(fid, chunk, off))
                pairs.append(s.close(fid))
            pairs.append(s.tree_disconnect())
        pairs.append(s.logoff())
        self.tcp_session(src, dst, 445, [c for c, _ in pairs], [r for _, r in pairs])

    def write(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name("." + p.name + ".tmp")
        with open(tmp, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, data in sorted(self.packets, key=lambda x: x[0]):
                sec = int(ts)
                f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(data), len(data)))
                f.write(data)
        os.replace(tmp, p)  # atomic: the replayer never sees half-written files
        return p


# --------------------------------------------------------------------------- spec-driven API
def build_from_spec(flows: list[dict], rng: random.Random) -> FlowBuilder:
    """flows: [{kind: http|dns|tls|smb|syn_scan, ...kwargs}] (used by scenarios)."""
    fb = FlowBuilder(rng)
    for f in flows:
        f = dict(f)
        kind = f.pop("kind")
        repeat = int(f.pop("repeat", 1))
        for _ in range(repeat):
            if kind == "http":
                fb.http(**f)
            elif kind == "dns":
                fb.dns(**f)
            elif kind == "tls":
                fb.tls(**f)
            elif kind == "smb":
                users = f.pop("user")
                for u in users if isinstance(users, (list, tuple)) else [users]:  # list -> one session per account
                    fb.smb(user=getattr(u, "sam", u), **f)
            elif kind == "syn_scan":
                ports = f.pop("ports")
                if isinstance(ports, str) and "-" in ports:
                    a, b = ports.split("-")
                    ports = range(int(a), int(b) + 1)
                fb.syn_scan(ports=[int(p) for p in ports], **f)
            else:
                raise ValueError(f"unknown pcap flow kind {kind!r}")
    return fb


BENIGN_UA = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Microsoft-CryptoAPI/10.0",
    "Windows-Update-Agent/10.0.10011.16384 Client-Protocol/2.50",
]


def benign_pcap(inv, helpers, rng: random.Random, flows: int = 20) -> FlowBuilder:
    """Office background traffic: DNS + HTTPS (browser/Windows JA3), some HTTP, SMB to the file server."""
    fb = FlowBuilder(rng)
    dns_server = (inv.dns_servers or [h.ip for h in inv.hosts_where(role="domain_controller")] or ["10.10.10.10"])[0]
    file_servers = inv.hosts_where(role="file_server")
    for _ in range(flows):
        ws = helpers.pick_host("workstation")
        user = helpers.owner_of(ws)
        r = rng.random()
        if r < 0.15 and file_servers and user:
            fs = rng.choice(file_servers)
            share = rng.choice(["Shared", "Departments", "home$"])
            docs = [f"{user.department}\\{rng.choice(['Q3_report', 'budget', 'minutes', 'roadmap', 'contacts'])}"
                    f"_{rng.randint(2024, 2026)}.{rng.choice(['docx', 'xlsx', 'pdf', 'pptx'])}"]
            fb.smb(ws.ip, fs.ip, user.sam, inv.netbios_domain, ws.name, fs.name, inv.domain, share=share,
                   files=docs, action=rng.choice(["read", "read", "read", "write"]))
            continue
        domain = rng.choice(inv.common_domains)
        dst = helpers.ext_ip()
        fb.dns(ws.ip, dns_server, domain, dst)
        if r < 0.80:
            fb.tls(ws.ip, dst, domain, profile=rng.choice(["browser", "browser", "browser", "windows"]))
        else:
            fb.http(ws.ip, dst, domain, rng.choice(["/", "/index.html", "/favicon.ico", "/api/v1/status",
                                                    "/msdownload/update/v3/static/trustedr/en/disallowedcertstl.cab"]),
                    ua=rng.choice(BENIGN_UA), body=b"<html><body>ok</body></html>")
    return fb
