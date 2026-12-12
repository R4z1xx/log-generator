"""Linux audit (auditd) records as written to /var/log/audit/audit.log on Ubuntu 24.04.

Format sources (verified against real captures, see wiki/Log-sources.md):
* kernel records (SYSCALL/EXECVE/CWD/PATH/PROCTITLE): real captures (Elastic beats/integrations test logs,
  laurel test data, Ubuntu Server docs). Strings are hex-encoded when they contain a byte < 0x21, > 0x7e or '"'.
* user-space records (USER_*/CRED_*/ADD_*): libaudit audit_log_acct_message() / audit_log_user_command(),
  OpenSSH audit-linux.c (built --with-audit=linux on Ubuntu), shadow 4.13 audit_logger() strings.
* PAM `grantors=` lists: derived from Ubuntu noble's /etc/pam.d files and libpam's rule that modules
  reached through a [success=N] jump are not grantors.
* log_format = ENRICHED (auditd default): a \\x1d separator, then the resolved names.
* No EOE records: auditd does not write them to the log file.
* name_format = hostname: records start with node=<short hostname> (all servers share one output file).

Assumed ruleset (documented in templates/linux_auditd/source.yml):
  -a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=unset -k exec
  -w /etc/sudoers -p wa -k scope ; -w /etc/sudoers.d/ -p wa -k scope
  -w /etc/ssh/sshd_config -p wa -k sshd
"""

from __future__ import annotations

import hashlib
import posixpath
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

SEP = "\x1d"
UNSET = 4294967295
LD_SO = "/lib64/ld-linux-x86-64.so.2"
INVALID_USER = "(invalid user)"

# Ubuntu noble PAM stacks (see module docstring for how grantors are derived)
G_AUTH = "pam_permit,pam_cap"
G_ACCT = "pam_permit"
G_CRED = "pam_permit,pam_cap"
G_SSHD_SESSION = ("pam_selinux,pam_loginuid,pam_keyinit,pam_permit,pam_umask,pam_unix,pam_systemd,"
                  "pam_motd,pam_motd,pam_mail,pam_limits,pam_env,pam_env,pam_selinux")
G_SUDO_SESSION = "pam_limits,pam_env,pam_env,pam_permit,pam_umask,pam_unix"
G_CRON_SESSION = "pam_loginuid,pam_env,pam_env,pam_permit,pam_umask,pam_unix,pam_limits"

BIN = {  # where Ubuntu 24.04 (usrmerge) keeps the commands we run
    "useradd": "/usr/sbin/useradd", "usermod": "/usr/sbin/usermod", "userdel": "/usr/sbin/userdel",
    "groupadd": "/usr/sbin/groupadd", "visudo": "/usr/sbin/visudo", "sshd": "/usr/sbin/sshd",
    "cron": "/usr/sbin/cron", "ss": "/usr/bin/ss", "ufw": "/usr/sbin/ufw", "ip": "/usr/sbin/ip", "run-parts": "/usr/bin/run-parts",
}
# setuid-root programs on Ubuntu 24.04 (-rwsr-xr-x): their PATH record has mode=0104755
SETUID = {"/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd", "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/gpasswd",
          "/usr/bin/newgrp", "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/fusermount3"}
INTERPRETERS = {"/bin/sh": "/usr/bin/dash", "/bin/bash": "/usr/bin/bash", "/usr/bin/python3": "/usr/bin/python3.12"}


def needs_encoding(s: str) -> bool:
    return any(c == '"' or ord(c) < 0x21 or ord(c) > 0x7E for c in s)


def kstr(s: str) -> str:
    """Kernel/libaudit string field: "quoted" or upper-case hex when it contains unsafe bytes."""
    return s.encode().hex().upper() if needs_encoding(s) else f'"{s}"'


def _stable(key: str, mod: int) -> int:
    return int(hashlib.sha256(key.encode()).hexdigest()[:12], 16) % mod


@dataclass
class Session:
    host: str
    user: str
    uid: int
    ses: int
    sshd_pid: int     # privileged monitor
    child_pid: int    # per-session child (CRED_ACQ in the child)
    shell_pid: int
    tty: int
    src_ip: str
    started: datetime
    last: datetime
    new: bool = True
    extra: dict = field(default_factory=dict)


class Audit:
    def __init__(self, helpers: Any):
        self.h = helpers
        self.rng: random.Random = helpers.rng
        self.sessions: dict[tuple[str, str], Session] = {}
        self._pids: dict[str, int] = {}
        self._ses: dict[str, int] = {}
        self._serial: dict[str, int] = {}
        self.local_uids: dict[str, int] = {}  # accounts created during a run (backdoors)
        self._clock: dict[str, float] = {}

    # ---------------------------------------------------------------- identities
    def uid(self, user: Any) -> int:
        name = str(getattr(user, "sam", user))
        if name == "root":
            return 0
        if name in self.local_uids:
            return self.local_uids[name]
        return self.h.linux_uid(user)

    def name_of(self, uid: int) -> str:
        if uid == 0:
            return "root"
        if uid == UNSET:
            return "unset"
        for n, u in self.local_uids.items():
            if u == uid:
                return n
        for u in self.h.inv.users:
            if self.h.linux_uid(u) == uid:
                return u.sam
        return str(uid)

    def add_local_user(self, name: str) -> int:
        """uid useradd hands out to a new local account (same value in auth.log and audit.log)."""
        if name in self.local_uids:
            return self.local_uids[name]
        taken = {self.h.linux_uid(u) for u in self.h.inv.users} | set(self.local_uids.values())
        uid = 1001
        while uid in taken:
            uid += 1
        self.local_uids[name] = uid
        return uid

    # ---------------------------------------------------------------- counters
    def _host(self, host: Any) -> str:
        return str(getattr(host, "name", host))

    def serial(self, host: Any) -> int:
        h = self._host(host)
        n = self._serial.get(h)
        if n is None:
            n = 40_000 + _stable(f"{self.h.inv.seed}:serial:{h}", 400_000)
        n += self.rng.randint(1, 6)  # serials are shared with records our ruleset/filters drop
        self._serial[h] = n
        return n

    def new_pid(self, host: Any) -> int:
        h = self._host(host)
        p = self._pids.get(h) or 2_000 + _stable(f"{self.h.inv.seed}:pid:{h}", 200_000)
        p += self.rng.randint(1, 40)
        if p > 4_190_000:
            p = 1_000
        self._pids[h] = p
        return p

    def new_ses(self, host: Any) -> int:
        h = self._host(host)
        s = self._ses.get(h) or 1 + _stable(f"{self.h.inv.seed}:ses:{h}", 3_000)
        s += 1
        self._ses[h] = s
        return s

    def session(self, host: Any, user: Any, now: datetime, src_ip: str | None = None,
                max_idle: int = 40) -> Session:
        """The user's current SSH session on a host; a new one after `max_idle` minutes."""
        key = (self._host(host), str(getattr(user, "sam", user)))
        s = self.sessions.get(key)
        if s and (now - s.last) < timedelta(minutes=max_idle) and (src_ip is None or src_ip == s.src_ip):
            s.new = False
            s.last = now
            return s
        sshd = self.new_pid(host)
        child = sshd + self.rng.randint(1, 3)
        s = Session(host=key[0], user=key[1], uid=self.uid(user), ses=self.new_ses(host), sshd_pid=sshd,
                    child_pid=child, shell_pid=child + self.rng.randint(1, 3), tty=self.free_pts(host),
                    src_ip=src_ip or self._src(user), started=now, last=now)
        self.sessions[key] = s
        return s

    def free_pts(self, host: Any) -> int:
        h = self._host(host)
        used = {s.tty for s in self.sessions.values() if s.host == h}
        used |= {s.extra["root"][2] for s in self.sessions.values() if s.host == h and "root" in s.extra}
        return min(set(range(len(used) + 1)) - used)

    def tty_of(self, host: Any, user: Any, root: bool = False) -> int:
        """pts number of the user's open session, or of its sudo root shell (auth.log lines reuse it)."""
        s = self.sessions.get((self._host(host), str(getattr(user, "sam", user))))
        if s and root and "root" in s.extra:
            return s.extra["root"][2]
        return s.tty if s else self.rng.randint(0, 3)

    def _src(self, user: Any) -> str:
        u = self.h.as_user(user)
        return u.workstation.ip if getattr(u, "workstation", None) else self.h.int_ip("workstations")

    # ---------------------------------------------------------------- record builders
    def _hdr(self, host: Any, rtype: str, t: datetime, serial: int) -> str:
        # auditd.conf name_format = hostname: every host writes to one shared file here, so keep the node= prefix
        h = self._host(host)
        # one clock per host, like the kernel: an event never gets an older stamp than the previous one, even when
        # builders that span seconds (login + command, cron, timers) overlap on the same host
        ts = max(round(t.timestamp(), 3), self._clock.get(h, 0.0))
        self._clock[h] = ts
        return f"node={h} type={rtype} msg=audit({ts:.3f}:{serial}): "

    def _tail(self, **kv: str) -> str:
        return SEP + " ".join(f'{k.replace("_", "-")}="{v}"' for k, v in kv.items())

    def user_msg(self, rtype: str, host: Any, t: datetime, pid: int, uid: int, auid: int, ses: int,
                 msg: str, extra_tail: dict | None = None) -> str:
        """A user-space record (PAM, sudo, shadow, sshd): kernel prefix + msg='...' + ENRICHED names."""
        tail = {"UID": self.name_of(uid), "AUID": self.name_of(auid), **(extra_tail or {})}
        return (self._hdr(host, rtype, t, self.serial(host)) +
                f"pid={pid} uid={uid} auid={auid} ses={ses} subj=unconfined msg='{msg}'" + self._tail(**tail))

    @staticmethod
    def acct(op: str, acct: str, exe: str, hostname: str = "?", addr: str = "?", terminal: str = "?",
             ok: bool = True) -> str:
        return f'op={op} acct={kstr(acct)} exe="{exe}" hostname={hostname} addr={addr} terminal={terminal} res={"success" if ok else "failed"}'

    @staticmethod
    def acct_id(op: str, uid: int, exe: str, hostname: str = "?", addr: str = "?", terminal: str = "?",
                ok: bool = True) -> str:
        return f'op={op} id={uid} exe="{exe}" hostname={hostname} addr={addr} terminal={terminal} res={"success" if ok else "failed"}'

    def _path(self, host: str, item: int, name: str, nametype: str = "NORMAL", mode: str = "0100755",
              ouid: int = 0, ogid: int = 0) -> str:
        inode = 100_000 + _stable(f"{self.h.inv.seed}:{host}:inode:{name}", 3_000_000)
        return (f"item={item} name={kstr(name)} inode={inode} dev=08:02 mode={mode} ouid={ouid} ogid={ogid} "
                f"rdev=00:00 nametype={nametype} cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0"
                + self._tail(OUID=self.name_of(ouid), OGID="root" if ogid == 0 else self.name_of(ogid)))

    def _syscall(self, host: str, t: datetime, serial: int, syscall: tuple[int, str], items: int, ppid: int,
                 pid: int, auid: int, uid: int, gid: int, tty: str, ses: int, comm: str, exe: str, key: str,
                 success: bool = True, exit_code: int = 0, a: tuple[str, ...] | None = None,
                 euid: int | None = None) -> str:
        euid = uid if euid is None else euid
        a = a or (f"{self.rng.randint(0x55a000000000, 0x5fffffffffff):x}", f"{self.rng.randint(0x55a000000000, 0x5fffffffffff):x}",
                  f"{self.rng.randint(0x55a000000000, 0x5fffffffffff):x}", f"{self.rng.choice([8, 0, 0, self.rng.randint(0x7ffc00000000, 0x7fffffffffff)]):x}")
        names = {k: self.name_of(v) for k, v in (("AUID", auid), ("UID", uid), ("EUID", euid))}
        g = "root" if gid == 0 else self.name_of(gid)
        return (self._hdr(host, "SYSCALL", t, serial) +
                f"arch=c000003e syscall={syscall[0]} success={'yes' if success else 'no'} exit={exit_code} "
                f"a0={a[0]} a1={a[1]} a2={a[2]} a3={a[3]} items={items} ppid={ppid} pid={pid} auid={auid} uid={uid} "
                f"gid={gid} euid={euid} suid={euid} fsuid={euid} egid={gid} sgid={gid} fsgid={gid} tty={tty} ses={ses} "
                f"comm={kstr(comm[:15])} exe={kstr(exe)} subj=unconfined key={kstr(key) if key else '(null)'}"
                + f"{SEP}ARCH=x86_64 SYSCALL={syscall[1]} "  # interpreted values are bare, resolved names quoted
                + self._tail(AUID=names["AUID"], UID=names["UID"], GID=g, EUID=names["EUID"], SUID=names["EUID"],
                             FSUID=names["EUID"], EGID=g, SGID=g, FSGID=g).lstrip(SEP))

    def execve(self, host: Any, t: datetime, argv: list[str], *, auid: int, uid: int, ses: int, ppid: int,
               tty: str, cwd: str, pid: int | None = None, key: str = "exec",
               path: str | None = None, euid: int | None = None) -> tuple[str, int]:
        """One execve event: SYSCALL + EXECVE + CWD + PATH(es) + PROCTITLE. Returns (lines, pid)."""
        h = self._host(host)
        pid = pid or self.new_pid(host)
        prog = argv[0]
        path = path or resolve(prog)
        interp = SCRIPTS.get(path)
        serial = self.serial(host)
        if interp:  # "#!" script: the kernel records the script, its interpreter and the loader
            exe, comm = INTERPRETERS[interp], posixpath.basename(path)
            paths = [self._path(h, 0, path), self._path(h, 1, interp), self._path(h, 2, LD_SO)]
        else:
            exe, comm = real(path), posixpath.basename(path)
            paths = [self._path(h, 0, path, mode="0104755" if exe in SETUID else "0100755"), self._path(h, 1, LD_SO)]
        gid = 0 if uid == 0 else uid
        lines = [self._syscall(h, t, serial, (59, "execve"), len(paths), ppid, pid, auid, uid, gid, tty, ses,
                               comm, exe, key, euid=euid)]
        args = " ".join(f"a{i}={kstr(x)}" for i, x in enumerate(argv))
        lines.append(self._hdr(host, "EXECVE", t, serial) + f"argc={len(argv)} {args}")
        lines.append(self._hdr(host, "CWD", t, serial) + f"cwd={kstr(cwd)}")
        lines += [self._hdr(host, "PATH", t, serial) + p for p in paths]
        title = "\0".join(argv).encode()[:128]
        pt = title.hex().upper() if needs_encoding(title.decode(errors="replace")) or b"\0" in title else f'"{title.decode()}"'
        lines.append(self._hdr(host, "PROCTITLE", t, serial) + f"proctitle={pt}")
        return "\n".join(lines), pid

    def file_write(self, host: Any, t: datetime, path: str, *, auid: int, uid: int, ses: int, ppid: int, pid: int,
                   tty: str, cwd: str, comm: str, exe: str, argv: list[str], key: str, create: bool = True) -> str:
        """openat(O_WRONLY|O_CREAT) hitting a -p wa watch: SYSCALL + CWD + PATH(parent, file) + PROCTITLE."""
        h = self._host(host)
        serial = self.serial(host)
        a = ("ffffff9c", f"{self.rng.randint(0x7ffc00000000, 0x7fffffffffff):x}", "241", "1b6")
        lines = [self._syscall(h, t, serial, (257, "openat"), 2, ppid, pid, auid, uid, 0 if uid == 0 else uid, tty,
                               ses, comm, exe, key, exit_code=3, a=a)]
        lines.append(self._hdr(host, "CWD", t, serial) + f"cwd={kstr(cwd)}")
        lines.append(self._hdr(host, "PATH", t, serial) + self._path(h, 0, posixpath.dirname(path) + "/", "PARENT", "040750"))
        lines.append(self._hdr(host, "PATH", t, serial) + self._path(h, 1, path, "CREATE" if create else "NORMAL", "0100644"))
        title = "\0".join(argv).encode()[:128]
        lines.append(self._hdr(host, "PROCTITLE", t, serial) + f"proctitle={title.hex().upper()}")
        return "\n".join(lines)

    # ---------------------------------------------------------------- composite events
    def ssh_login(self, host: Any, user: Any, now: datetime, src_ip: str | None = None, method: str = "publickey",
                  motd: bool = True) -> str:
        """Successful SSH login on Ubuntu: PAM records, LOGIN, sshd USER_LOGIN, the login shell, pam_motd."""
        s = self.session(host, user, now, src_ip, max_idle=0)
        t, out, name = now, [], s.user
        ip, sshd = s.src_ip, s.sshd_pid
        pam = dict(exe="/usr/sbin/sshd", hostname=ip, addr=ip, terminal="ssh")
        if method == "password":  # a publickey login never reaches PAM authentication
            out.append(self.user_msg("USER_AUTH", host, t, sshd, 0, UNSET, UNSET, self.acct("PAM:authentication grantors=" + G_AUTH, name, **pam)))
        t += timedelta(milliseconds=self.rng.randint(2, 9))
        out.append(self.user_msg("USER_ACCT", host, t, sshd, 0, UNSET, UNSET, self.acct("PAM:accounting grantors=" + G_ACCT, name, **pam)))
        out.append(self.user_msg("CRED_ACQ", host, t, sshd, 0, UNSET, UNSET, self.acct("PAM:setcred grantors=" + G_CRED, name, **pam)))
        t += timedelta(milliseconds=self.rng.randint(1, 4))
        out.append(self._hdr(host, "LOGIN", t, self.serial(host)) +
                   f"pid={sshd} uid=0 subj=unconfined old-auid={UNSET} auid={s.uid} tty=(none) old-ses={UNSET} ses={s.ses} res=1"
                   + self._tail(UID="root", OLD_AUID="unset", AUID=name))
        t += timedelta(milliseconds=self.rng.randint(5, 20))
        if motd:  # pam_motd runs the dynamic MOTD inside session_open, as root, after pam_loginuid set the auid
            t, lines = self._motd(host, t, s)
            out += lines
        t += timedelta(milliseconds=self.rng.randint(3, 15))
        out.append(self.user_msg("USER_START", host, t, sshd, 0, s.uid, s.ses, self.acct("PAM:session_open grantors=" + G_SSHD_SESSION, name, **pam)))
        out.append(self.user_msg("CRED_ACQ", host, t, s.child_pid, 0, s.uid, s.ses, self.acct("PAM:setcred grantors=" + G_CRED, name, **pam)))
        t += timedelta(milliseconds=self.rng.randint(5, 30))
        out.append(self.user_msg("USER_LOGIN", host, t, sshd, 0, s.uid, s.ses,
                                 self.acct_id("login", s.uid, "/usr/sbin/sshd", ip, ip, f"/dev/pts/{s.tty}"), {"ID": name}))
        t += timedelta(milliseconds=self.rng.randint(5, 30))
        lines, _ = self.execve(host, t, ["-bash"], auid=s.uid, uid=s.uid, ses=s.ses, ppid=s.child_pid,
                               pid=s.shell_pid, tty=f"pts{s.tty}", cwd=f"/home/{name}", path="/bin/bash")  # passwd shell
        out.append(lines)
        s.last = t
        return "\n".join(out)

    def _motd(self, host: Any, t: datetime, s: Session) -> tuple[datetime, list[str]]:
        """pam_motd: run-parts over /etc/update-motd.d (Ubuntu 24.04 default scripts), as root, no tty."""
        out = []
        lines, rp = self.execve(host, t, ["run-parts", "--lsbsysinit", "/etc/update-motd.d"], auid=s.uid, uid=0,
                                ses=s.ses, ppid=s.sshd_pid, tty="(none)", cwd="/")
        out.append(lines)
        for script, children in [("00-header", [["uname", "-o"], ["uname", "-r"], ["uname", "-m"]]), ("10-help-text", []),
                                 ("50-motd-news", []), ("91-release-upgrade", []), ("98-reboot-required", [])]:
            t += timedelta(milliseconds=self.rng.randint(1, 12))
            lines, sp = self.execve(host, t, [f"/etc/update-motd.d/{script}"], auid=s.uid, uid=0, ses=s.ses, ppid=rp,
                                    tty="(none)", cwd="/")
            out.append(lines)
            for argv in children:
                t += timedelta(milliseconds=self.rng.randint(1, 6))
                out.append(self.execve(host, t, argv, auid=s.uid, uid=0, ses=s.ses, ppid=sp, tty="(none)", cwd="/")[0])
        return t, out

    def ssh_logout(self, host: Any, user: Any, now: datetime) -> str:
        s = self.session(host, user, now)
        pam = dict(exe="/usr/sbin/sshd", hostname=s.src_ip, addr=s.src_ip, terminal="ssh")
        out = [self.user_msg("USER_END", host, now, s.sshd_pid, 0, s.uid, s.ses, self.acct("PAM:session_close grantors=" + G_SSHD_SESSION, s.user, **pam)),
               self.user_msg("CRED_DISP", host, now, s.sshd_pid, 0, s.uid, s.ses, self.acct("PAM:setcred grantors=" + G_CRED, s.user, **pam))]
        self.sessions.pop((s.host, s.user), None)
        return "\n".join(out)

    def ssh_failure(self, host: Any, user: str, src_ip: str, now: datetime, valid: bool = True) -> str:
        """Failed password: PAM USER_AUTH (valid accounts only) and sshd's own USER_LOGIN res=failed."""
        pid = self.new_pid(host)
        out = []
        if valid:
            out.append(self.user_msg("USER_AUTH", host, now, pid, 0, UNSET, UNSET,
                                     self.acct("PAM:authentication grantors=?", user, "/usr/sbin/sshd", src_ip, src_ip, "ssh", ok=False)))
        # pam_unix delays the answer ~2 s; kept to a few ms so records stay in time order with other events
        t = now + timedelta(milliseconds=self.rng.randint(2, 15))
        out.append(self.user_msg("USER_LOGIN", host, t, pid, 0, UNSET, UNSET,
                                 self.acct("login", user if valid else INVALID_USER, "/usr/sbin/sshd", "?", src_ip, "sshd", ok=False)))
        return "\n".join(out)

    def command(self, host: Any, user: Any, now: datetime, argv: list[str], cwd: str | None = None,
                src_ip: str | None = None) -> str:
        """A command typed in the user's SSH session (logs the login first when the session is new)."""
        s, out, now = self._ensure_session(host, user, now, src_ip)
        lines, _ = self.execve(host, now, argv, auid=s.uid, uid=s.uid, ses=s.ses, ppid=s.shell_pid,
                               tty=f"pts{s.tty}", cwd=cwd or f"/home/{s.user}")
        out.append(lines)
        s.last = now
        return "\n".join(out)

    def _ensure_session(self, host: Any, user: Any, now: datetime, src_ip: str | None) -> tuple[Session, list[str], datetime]:
        s = self.session(host, user, now, src_ip)
        if not s.new:
            return s, [], now
        self.sessions.pop((s.host, s.user), None)
        login = self.ssh_login(host, user, now, src_ip)
        return self.sessions[(self._host(host), s.user)], [login], now + timedelta(seconds=self.rng.uniform(1, 4))

    def sudo(self, host: Any, user: Any, now: datetime, argv: list[str], cwd: str | None = None,
             src_ip: str | None = None, watch: tuple[str, str] | None = None, keep_open: bool = False) -> str:
        """`sudo <argv>`: exec of sudo, PAM + USER_CMD records, the command as root (auid stays the user).

        keep_open=True for an interactive root shell (`sudo bash`): follow with root_command() steps and
        sudo_close(), so every record keeps the time order of the other events on the host."""
        s, out, now = self._ensure_session(host, user, now, src_ip)
        cwd = cwd or f"/home/{s.user}"
        tty_k, tty_pam, tty_cmd = f"pts{s.tty}", f"/dev/pts/{s.tty}", f"pts/{s.tty}"
        lines, sudo_pid = self.execve(host, now, ["sudo", *argv], auid=s.uid, uid=s.uid, ses=s.ses, ppid=s.shell_pid,
                                      tty=tty_k, cwd=cwd, euid=0)  # setuid root
        out.append(lines)
        t = now + timedelta(milliseconds=self.rng.randint(3, 15))
        out.append(self.user_msg("USER_ACCT", host, t, sudo_pid, s.uid, s.uid, s.ses,
                                 self.acct("PAM:accounting grantors=" + G_ACCT, s.user, "/usr/bin/sudo", terminal=tty_pam)))
        cmd = " ".join([resolve(argv[0]), *argv[1:]])  # sudo logs the command it resolved via secure_path
        out.append(self.user_msg("USER_CMD", host, t, sudo_pid, s.uid, s.uid, s.ses,
                                 f'cwd={kstr(cwd)} cmd={kstr(cmd)} exe="/usr/bin/sudo" terminal={tty_cmd} res=success'))
        out.append(self.user_msg("CRED_REFR", host, t, sudo_pid, 0, s.uid, s.ses,
                                 self.acct("PAM:setcred grantors=" + G_CRED, "root", "/usr/bin/sudo", terminal=tty_pam)))
        out.append(self.user_msg("USER_START", host, t, sudo_pid, 0, s.uid, s.ses,
                                 self.acct("PAM:session_open grantors=" + G_SUDO_SESSION, "root", "/usr/bin/sudo", terminal=tty_pam)))
        # Ubuntu's sudoers has "Defaults use_pty": a monitor child (sudo_pid+1) runs the command on a new pts
        root_tty = self.free_pts(host)
        t += timedelta(milliseconds=self.rng.randint(2, 10))
        lines, root_pid = self.execve(host, t, argv, auid=s.uid, uid=0, ses=s.ses, ppid=sudo_pid + 1,
                                      tty=f"pts{root_tty}", cwd=cwd)
        out.append(lines)
        out += self._shadow_records(host, t, argv, s, root_pid, root_tty)
        if watch:  # the command writes a watched file (e.g. tee /etc/sudoers.d/x)
            t += timedelta(milliseconds=self.rng.randint(1, 5))
            out.append(self.file_write(host, t, watch[0], auid=s.uid, uid=0, ses=s.ses, ppid=sudo_pid + 1, pid=root_pid,
                                       tty=f"pts{root_tty}", cwd=cwd, comm=posixpath.basename(argv[0]),
                                       exe=real(resolve(argv[0])), argv=argv, key=watch[1]))
        s.extra["root"] = (sudo_pid, root_pid, root_tty, cwd)
        s.last = t
        if keep_open:
            return "\n".join(out)
        out.append(self.sudo_close(host, user, t + timedelta(seconds=self.rng.uniform(0.05, 2))))
        return "\n".join(out)

    def root_command(self, host: Any, user: Any, now: datetime, argv: list[str],
                     watch: tuple[str, str] | None = None) -> str:
        """A command typed in the root shell opened by sudo(keep_open=True)."""
        s = self.session(host, user, now)
        if "root" not in s.extra:  # no root shell open: run it through sudo
            return self.sudo(host, user, now, argv, watch=watch)
        _, shell, tty, cwd = s.extra["root"]
        lines, pid = self.execve(host, now, argv, auid=s.uid, uid=0, ses=s.ses, ppid=shell, tty=f"pts{tty}", cwd=cwd)
        out = [lines, *self._shadow_records(host, now, argv, s, pid, tty)]
        if watch:
            out.append(self.file_write(host, now + timedelta(milliseconds=self.rng.randint(1, 5)), watch[0], auid=s.uid,
                                       uid=0, ses=s.ses, ppid=shell, pid=pid, tty=f"pts{tty}", cwd=cwd,
                                       comm=posixpath.basename(argv[0]), exe=real(resolve(argv[0])), argv=argv, key=watch[1]))
        return "\n".join(out)

    def sudo_close(self, host: Any, user: Any, now: datetime) -> str:
        s = self.session(host, user, now)
        sudo_pid = s.extra.pop("root", (self.new_pid(host),))[0]
        tty_pam = f"/dev/pts/{s.tty}"
        return "\n".join([
            self.user_msg("USER_END", host, now, sudo_pid, 0, s.uid, s.ses,
                          self.acct("PAM:session_close grantors=" + G_SUDO_SESSION, "root", "/usr/bin/sudo", terminal=tty_pam)),
            self.user_msg("CRED_DISP", host, now, sudo_pid, 0, s.uid, s.ses,
                          self.acct("PAM:setcred grantors=" + G_CRED, "root", "/usr/bin/sudo", terminal=tty_pam))])

    def _shadow_records(self, host: Any, t: datetime, argv: list[str], s: Session, pid: int, tty: int) -> list[str]:
        """shadow 4.13 audit_logger() calls: acct="name" when called with AUDIT_NO_ID, else id=<uid>.
        libaudit fills hostname with gethostname() because the tool runs on a pts."""
        prog, out = posixpath.basename(argv[0]), []
        where = dict(hostname=self._host(host), addr="?", terminal=f"pts/{tty}")
        exe = real(resolve(prog))
        if prog == "useradd":
            name = argv[-1]
            uid = self.add_local_user(name)
            out.append(self.user_msg("ADD_GROUP", host, t, pid, 0, s.uid, s.ses, self.acct("adding group", name, exe, **where)))
            out.append(self.user_msg("ADD_USER", host, t, pid, 0, s.uid, s.ses, self.acct_id("adding user", uid, exe, **where), {"ID": name}))
            if "-m" in argv:
                out.append(self.user_msg("ADD_USER", host, t, pid, 0, s.uid, s.ses,
                                         self.acct_id("adding home directory", uid, exe, **where), {"ID": name}))
        elif prog == "usermod" and ("-aG" in argv or "-G" in argv):
            name = argv[-1]
            for op in ("adding user to group", "adding user to shadow group"):
                out.append(self.user_msg("USER_CHAUTHTOK", host, t, pid, 0, s.uid, s.ses, self.acct(op, name, exe, **where)))
        return out

    def cron(self, host: Any, now: datetime, user: str = "root") -> str:
        """A cron job session (no execve records: the ruleset only logs auid>=1000)."""
        pid = self.new_pid(host)
        uid = self.uid(user)
        ses = self.new_ses(host)
        c = dict(exe="/usr/sbin/cron", terminal="cron")
        out = [self.user_msg("USER_ACCT", host, now, pid, 0, UNSET, UNSET, self.acct("PAM:accounting grantors=" + G_ACCT, user, **c)),
               self.user_msg("CRED_ACQ", host, now, pid, 0, UNSET, UNSET, self.acct("PAM:setcred grantors=" + G_CRED, user, **c)),
               self._hdr(host, "LOGIN", now, self.serial(host)) +
               f"pid={pid} uid=0 subj=unconfined old-auid={UNSET} auid={uid} tty=(none) old-ses={UNSET} ses={ses} res=1"
               + self._tail(UID="root", OLD_AUID="unset", AUID=user),
               self.user_msg("USER_START", host, now, pid, 0, uid, ses, self.acct("PAM:session_open grantors=" + G_CRON_SESSION, user, **c)),
               self.user_msg("CRED_REFR", host, now, pid, 0, uid, ses, self.acct("PAM:setcred grantors=" + G_CRED, user, **c))]
        t = now + timedelta(milliseconds=self.rng.randint(5, 900))
        out += [self.user_msg("CRED_DISP", host, t, pid, 0, uid, ses, self.acct("PAM:setcred grantors=" + G_CRED, user, **c)),
                self.user_msg("USER_END", host, t, pid, 0, uid, ses, self.acct("PAM:session_close grantors=" + G_CRON_SESSION, user, **c))]
        return "\n".join(out)

    def service(self, host: Any, now: datetime, unit: str, start: bool = True) -> str:
        msg = f'unit={unit} comm="systemd" exe="/usr/lib/systemd/systemd" hostname=? addr=? terminal=? res=success'
        return self.user_msg("SERVICE_START" if start else "SERVICE_STOP", host, now, 1, 0, UNSET, UNSET, msg)


SCRIPTS = {  # "#!" scripts we execute and their interpreter line
    "/etc/update-motd.d/00-header": "/bin/sh", "/etc/update-motd.d/10-help-text": "/bin/sh",
    "/etc/update-motd.d/50-motd-news": "/bin/sh", "/etc/update-motd.d/91-release-upgrade": "/bin/sh",
    "/etc/update-motd.d/98-reboot-required": "/bin/sh",
}


def resolve(prog: str) -> str:
    """Path the shell (or sudo's secure_path) finds for a command name."""
    return prog if prog.startswith("/") else BIN.get(prog, f"/usr/bin/{prog}")


def real(path: str) -> str:
    """exe= is the resolved file: /bin, /sbin and /lib64 are symlinks into /usr on Ubuntu (usrmerge)."""
    for d in ("/bin/", "/sbin/", "/lib64/"):
        if path.startswith(d):
            path = "/usr" + path
    # ... and some commands are symlinks (dash as sh, alternatives for vim)
    return {"/usr/bin/sh": "/usr/bin/dash", "/usr/bin/python3": "/usr/bin/python3.12",
            "/usr/bin/vim": "/usr/bin/vim.basic"}.get(path, path)

