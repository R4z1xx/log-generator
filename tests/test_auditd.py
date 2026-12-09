"""Linux auditd (audit.log, ENRICHED) format rules and the SSH brute-force story across auth.log and audit.log."""
import asyncio
import re
from datetime import datetime, timedelta, timezone

import pytest

from loggen.auditd import kstr, needs_encoding
from loggen.events import FORMATTERS

REC = re.compile(r"^node=[\w.-]+ type=([A-Z_]+) msg=audit\((\d{10}\.\d{3}):(\d+)\): (.*)$")


def lines(text):
    return [l for l in text.split("\n") if l]


def parse(line):
    m = REC.match(line)
    assert m, line
    return m.group(1), m.group(2), int(m.group(3)), m.group(4)


def test_string_encoding():
    assert kstr("/usr/bin/id") == '"/usr/bin/id"'
    assert kstr("/tmp/my dir") == "2F746D702F6D7920646972"          # space -> upper-case hex
    assert kstr('say "hi"') == "7361792022686922"                   # double quote -> hex
    assert kstr("café") == "636166C3A9"                             # non-ASCII -> hex
    assert not needs_encoding("PAM:session_open") and needs_encoding("(invalid user)")


@pytest.fixture()
def audit(app):
    return app.renderer.helpers.audit


@pytest.fixture()
def bastion(inv):
    return next(h for h in inv.hosts if h.public_ip and 22 in h.services)


def test_records_and_events(app, audit, bastion):
    user = app.renderer.helpers.pick_user(admin=True)
    now = datetime.now(timezone.utc)
    out = lines(audit.ssh_login(bastion, user, now, "203.0.113.7", method="password"))
    out += lines(audit.sudo(bastion, user, now + timedelta(seconds=5), ["systemctl", "restart", "nginx"]))
    out += lines(audit.ssh_logout(bastion, user, now + timedelta(seconds=30)))
    serials, by_serial = [], {}
    for l in out:
        rtype, stamp, serial, body = parse(l)
        assert rtype != "EOE" and l.startswith(f"node={bastion.name} type=")          # auditd never writes EOE to the file
        assert l.count("\x1d") <= 1
        if rtype in ("SYSCALL", "PATH") or rtype.startswith(("USER_", "CRED_")) or rtype == "LOGIN":
            assert "\x1d" in l                               # ENRICHED tail
        if serials and serial != serials[-1]:
            assert serial > serials[-1]
        serials.append(serial)
        by_serial.setdefault(serial, set()).add(stamp)
    assert all(len(s) == 1 for s in by_serial.values())      # records of one event share timestamp:serial
    types = [parse(l)[0] for l in out]
    assert types[:4] == ["USER_AUTH", "USER_ACCT", "CRED_ACQ", "LOGIN"]
    assert "USER_LOGIN" in types and types[-2:] == ["USER_END", "CRED_DISP"]
    uid = app.renderer.helpers.linux_uid(user)
    sys_ = [l for l in out if " type=SYSCALL " in l]
    assert all(f" auid={uid} " in l for l in sys_)
    assert all(re.search(r'\x1dARCH=x86_64 SYSCALL=(execve|openat) AUID="[^"]+" UID="[^"]+" GID="[^"]+" EUID=', l) for l in sys_)
    shell = next(i for i, l in enumerate(out) if 'a0="-bash"' in l)
    assert 'exe="/usr/bin/bash"' in out[shell - 1] and 'name="/bin/bash"' in out[shell + 2]
    user_tty = re.search(r"terminal=/dev/pts/(\d+)", next(l for l in out if "type=USER_LOGIN" in l)).group(1)
    cmd = next(l for l in out if " type=USER_CMD " in l)
    assert f"terminal=pts/{user_tty} " in cmd and "cmd=2F7573722F62696E2F73797374656D63746C2072657374617274206E67696E78" in cmd
    root_exec = next(l for l in sys_ if 'comm="systemctl"' in l)
    assert " uid=0 " in root_exec and f" tty=pts{user_tty} " not in root_exec   # sudo use_pty: new pts


def test_failed_logins(audit, bastion):
    now = datetime.now(timezone.utc)
    valid = lines(audit.ssh_failure(bastion, "root", "203.0.113.9", now))
    assert [parse(l)[0] for l in valid] == ["USER_AUTH", "USER_LOGIN"]
    assert "res=failed" in valid[0] and 'acct="root"' in valid[1] and "terminal=sshd" in valid[1]
    invalid = lines(audit.ssh_failure(bastion, "oracle", "203.0.113.9", now, valid=False))
    assert len(invalid) == 1 and "acct=28696E76616C6964207573657229" in invalid[0]


def test_syslog_replaces_first_separator(app):
    ev = app.renderer.render("linux_auditd", "service")[0]
    assert "\x1d" in ev.body
    line = FORMATTERS["rfc3164"](ev)
    assert "\x1d" not in line and re.match(r"^<182>\w{3} [ \d]\d \d\d:\d\d:\d\d (\S+) audispd: node=\1 type=SERVICE_START ", line)
    assert FORMATTERS["body"](ev) == ev.body


@pytest.fixture()
def fast_sleep(monkeypatch):
    real = asyncio.sleep

    async def short(d, *a, **k):
        return await real(0)
    monkeypatch.setattr(asyncio, "sleep", short)


def test_ssh_bruteforce_story(app, fast_sleep):
    events = []
    app.runner.emit = events.append
    rec = asyncio.run(app.runner.run(app.scenarios["ssh_bruteforce_success"]))
    ents = rec["entities"]
    victim, backdoor, ip = ents["victim_user"]["user"], ents["backdoor"], ents["attacker_ip"]
    auth = [e.body for e in events if e.source == "linux_auth"]
    audit = [e.body for e in events if e.source == "linux_auditd"]
    uid = app.renderer.helpers.linux_uid(victim)
    assert any(f"Accepted password for {victim} from {ip}" in l for l in auth)
    login = next(l for l in audit if " type=USER_LOGIN " in l and "res=success" in l)
    assert f"id={uid} " in login and f"addr={ip} " in login
    tty = re.search(r"terminal=/dev/pts/(\d+)", login).group(1)
    sudo_lines = [l for l in auth if "COMMAND=" in l]
    assert sudo_lines and all(f"TTY=pts/{tty} " in l for l in sudo_lines)
    add = next(l for l in audit if " type=ADD_USER " in l and "op=adding user " in l)
    new_uid = re.search(r"op=adding user id=(\d+)", add).group(1)
    assert any(f"new user: name={backdoor}, UID={new_uid}," in l for l in auth)
    assert any(f'acct="{backdoor}"' in l and "adding user to shadow group" in l for l in audit)
    watch = [l for l in audit if 'key="scope"' in l]
    assert len(watch) == 1 and "syscall=257" in watch[0] and " uid=0 " in watch[0]
    assert any(f'name="/etc/sudoers.d/{backdoor}"' in l and "nametype=CREATE" in l for l in audit)
    assert all(f" auid={uid} " in l for l in audit if " type=SYSCALL " in l)
