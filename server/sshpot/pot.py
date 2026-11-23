#!/usr/bin/env python3
"""
sshpot -- credential-logging SSH honeypot with a FAKE shell, for AnonyViet SSHWATCH.

* Speaks real SSH (asyncssh) and records every username/password tried.
* A short list of notoriously weak credentials is "accepted" into a fake shell.
  The fake shell is pure string handling: it never runs a program, never touches
  the filesystem, never opens a network connection. Commands are only recorded
  and answered with canned output. No SFTP/SCP, no port forwarding, no agent
  or X11 forwarding.
* Everything else is rejected.

Runs as the unprivileged `sshpot` user; binding low ports comes from
AmbientCapabilities=CAP_NET_BIND_SERVICE in the systemd unit.

Output: one JSON object per line in LOG_PATH, kinds:
    auth   a password attempt that was rejected
    login  a weak password that was "accepted" into the fake shell
    cmd    a command typed/exec'd in the fake shell
    conn   a connection that never tried a password
"""
import asyncio
import hashlib
import json
import os
import re
import shlex
import struct
import time
import uuid

import asyncssh

HOST = os.environ.get("SSHPOT_HOST", "")  # "" = every interface, IPv4 and IPv6
PORTS = [int(p) for p in os.environ.get("SSHPOT_PORTS", os.environ.get("SSHPOT_PORT", "22")).split()]
LOG_PATH = os.environ.get("SSHPOT_LOG", "/var/log/sshpot/attempts.jsonl")
KEY_DIR = os.environ.get("SSHPOT_KEYS", "/var/lib/sshpot")
BANNER = os.environ.get("SSHPOT_VERSION", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
IGNORE_IPS = set(filter(None, os.environ.get("SSHPOT_IGNORE", "127.0.0.1 ::1").split()))
FAKE_SHELL = os.environ.get("SSHPOT_FAKE_SHELL", "1") == "1"

MAX_CONNS = 256          # total concurrent connections
MAX_PER_IP = 8           # concurrent connections from one IP
MAX_TRIES = 6            # password attempts per connection, then disconnect
REJECT_DELAY = 1.2       # seconds before each "Permission denied", like real sshd
FIELD_MAX = 128          # truncate attacker-controlled strings
CMD_MAX = 512
SHELL_MAX_CMDS = 150     # per session
SHELL_MAX_SECONDS = 180  # per session
SHELL_IDLE = 60

# Weak credentials that open the fake shell. Bots that "succeed" reveal what
# they do next (recon, droppers, miners, key planting).
WEAK = {
    ("root", "123456"), ("root", "root"), ("root", "admin"), ("root", "password"),
    ("root", "12345678"), ("root", "1234"), ("root", "123"), ("root", "toor"),
    ("admin", "admin"), ("admin", "123456"), ("ubuntu", "ubuntu"), ("pi", "raspberry"),
    ("test", "test"), ("user", "user"), ("oracle", "oracle"), ("guest", "guest"),
}

_active = {}             # ip -> open connection count


def clip(s, n=FIELD_MAX):
    s = s if isinstance(s, str) else str(s)
    return s[:n]


def write(rec):
    rec["ts"] = round(time.time(), 3)
    line = json.dumps(rec, ensure_ascii=False) + "\n"
    try:
        # reopen each time so logrotate's rename/create is picked up naturally
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)
    except OSError:
        pass


def hassh_of(kexinit):
    """HASSH = md5(kex;enc_c2s;mac_c2s;comp_c2s) of the client's KEXINIT."""
    try:
        buf = bytes(kexinit)
        if not buf:
            return ""
        pos = 17 if buf[0] == 20 else 16  # [msg type] + 16-byte cookie
        lists = []
        for _ in range(10):
            (n,) = struct.unpack(">I", buf[pos:pos + 4])
            pos += 4
            lists.append(buf[pos:pos + n].decode("ascii", "replace"))
            pos += n
        kex, _hk, enc_c2s, _e2, mac_c2s, _m2, cmp_c2s = lists[:7]
        return hashlib.md5(";".join((kex, enc_c2s, mac_c2s, cmp_c2s)).encode()).hexdigest()
    except Exception:
        return ""


# --------------------------------------------------------------------- fake shell
HOSTNAME = "srv-prod-01"
UNAME = {
    "-a": "Linux %s 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux" % HOSTNAME,
    "-s": "Linux", "-n": HOSTNAME, "-r": "5.15.0-91-generic", "-m": "x86_64", "-p": "x86_64",
    "-v": "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023", "-o": "GNU/Linux", "": "Linux",
}
CPUINFO = "\n".join(
    "processor\t: %d\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\n"
    "cpu MHz\t\t: 2399.998\ncache size\t: 35840 KB\ncpu cores\t: 4\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch avx2 bmi1 bmi2\n" % i
    for i in range(4))
FREE = ("               total        used        free      shared  buff/cache   available\n"
        "Mem:            7951        1204        5321          12        1425        6476\n"
        "Swap:           2047           0        2047")
FREE_H = ("               total        used        free      shared  buff/cache   available\n"
          "Mem:           7.8Gi       1.2Gi       5.2Gi        12Mi       1.4Gi       6.3Gi\n"
          "Swap:          2.0Gi          0B       2.0Gi")
PASSWD = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "bin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
          "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
          "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash")
LS_ROOT = "snap"
PS = ("    PID TTY          TIME CMD\n   1337 pts/0    00:00:00 bash\n   1402 pts/0    00:00:00 ps")
PS_AUX = ("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
          "root           1  0.0  0.1 167700 11520 ?        Ss   Nov20   0:09 /sbin/init\n"
          "root         612  0.0  0.0  15420  9012 ?        Ss   Nov20   0:00 sshd: /usr/sbin/sshd -D\n"
          "root         640  0.0  0.0   6896  2944 ?        Ss   Nov20   0:00 /usr/sbin/cron -f\n"
          "root        1337  0.0  0.0   8628  5320 pts/0    Ss   01:02   0:00 -bash\n"
          "root        1402  0.0  0.0  10072  3412 pts/0    R+   01:02   0:00 ps aux")
SILENT = {"cd", "export", "unset", "ulimit", "chmod", "chown", "chattr", "rm", "mkdir", "touch", "kill",
          "pkill", "killall", "sleep", "set", "umask", "history", "unalias", "alias", "sync", "true",
          "nohup", "source", ".", "service", "systemctl", "iptables", "ufw", "setenforce", "sysctl",
          "mount", "cp", "mv", "ln", "su", "sudo", "sh", "bash", "clear", "crontab", "passwd", "useradd",
          "usermod", "chpasswd", "echo>", "disown", "exec", "trap", "renice", "nice"}
NOT_FOUND = "-bash: %s: command not found"


class FakeShell:
    def __init__(self, user):
        self.user = user
        self.cwd = "/root" if user == "root" else "/home/%s" % user

    def prompt(self):
        sigil = "#" if self.user == "root" else "$"
        here = "~" if self.cwd in ("/root", "/home/%s" % self.user) else self.cwd
        return "%s@%s:%s%s " % (self.user, HOSTNAME, here, sigil)

    async def run_line(self, line):
        """Return the text output for a full command line (pipes/; handled crudely)."""
        out = []
        for chunk in re.split(r"\s*(?:;|&&|\|\|)\s*", line):
            if not chunk.strip():
                continue
            stages = [s.strip() for s in chunk.split("|")]
            text = await self.run_one(stages[0])
            for st in stages[1:]:
                text = self.filter(st, text)
            if text:
                out.append(text)
        return "\n".join(out)

    def filter(self, stage, text):
        try:
            argv = shlex.split(stage)
        except ValueError:
            argv = stage.split()
        if not argv:
            return text
        lines = text.split("\n") if text else []
        cmd = argv[0]
        if cmd == "wc":
            return str(len(lines)) if "-l" in argv else "%d %d %d" % (len(lines), len(text.split()), len(text))
        if cmd == "grep":
            pats = [a for a in argv[1:] if not a.startswith("-")]
            if not pats:
                return text
            inv = "-v" in argv
            ci = "-i" in argv or "-c" in argv
            p = pats[0].lower() if ci else pats[0]
            sel = [l for l in lines if ((p in (l.lower() if ci else l)) != inv)]
            return str(len(sel)) if "-c" in argv else "\n".join(sel)
        if cmd in ("head", "tail"):
            n = 10
            for i, a in enumerate(argv):
                if a == "-n" and i + 1 < len(argv) and argv[i + 1].isdigit():
                    n = int(argv[i + 1])
                elif a.startswith("-") and a[1:].isdigit():
                    n = int(a[1:])
            return "\n".join(lines[:n] if cmd == "head" else lines[-n:])
        if cmd == "awk":
            m = re.search(r"\$(\d+)", stage)
            if m:
                k = int(m.group(1))
                return "\n".join((l.split()[k - 1] if k and len(l.split()) >= k else l) for l in lines)
            return text
        if cmd in ("sort", "uniq", "cat", "tr", "sed", "cut", "xargs", "base64", "tee"):
            return text
        if cmd in ("sh", "bash"):
            return ""
        return text

    async def run_one(self, cmd_line):
        try:
            argv = shlex.split(cmd_line)
        except ValueError:
            argv = cmd_line.split()
        if not argv:
            return ""
        # strip env assignments and redirections
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv.pop(0)
        argv = [a for a in argv if not re.match(r"^\d?[<>]", a)]
        if not argv:
            return ""
        if argv[0].startswith(("./", "/tmp/", "/dev/shm/", "/var/tmp/", "/run/")):
            return "-bash: %s: Permission denied" % argv[0]
        cmd = argv[0].rsplit("/", 1)[-1]
        args = argv[1:]
        if cmd in ("exit", "logout", "quit"):
            raise EOFError
        if cmd == "uname":
            flag = args[0] if args else ""
            return UNAME.get(flag, UNAME["-a"] if "a" in flag else "Linux")
        if cmd == "whoami":
            return self.user
        if cmd == "id":
            return "uid=0(root) gid=0(root) groups=0(root)" if self.user == "root" else \
                "uid=1000(%s) gid=1000(%s) groups=1000(%s),27(sudo)" % ((self.user,) * 3)
        if cmd == "hostname":
            return HOSTNAME
        if cmd == "pwd":
            return self.cwd
        if cmd == "cd":
            if args and args[0].startswith("/"):
                self.cwd = args[0].rstrip("/") or "/"
            elif args and args[0] not in ("~", "-"):
                self.cwd = (self.cwd.rstrip("/") + "/" + args[0]).replace("//", "/")
            else:
                self.cwd = "/root" if self.user == "root" else "/home/%s" % self.user
            return ""
        if cmd == "nproc":
            return "4"
        if cmd == "uptime":
            return " 01:02:11 up 37 days,  4:12,  1 user,  load average: 0.08, 0.03, 0.01"
        if cmd == "w":
            return (" 01:02:11 up 37 days,  4:12,  1 user,  load average: 0.08, 0.03, 0.01\n"
                    "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
                    "%s     pts/0    -                01:02    0.00s  0.01s  0.00s w" % self.user)
        if cmd == "free":
            return FREE_H if "-h" in args else FREE
        if cmd == "df":
            return ("Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        79G  6.1G   73G   8% /\n"
                    "tmpfs           3.9G     0  3.9G   0% /dev/shm")
        if cmd == "lscpu":
            return ("Architecture:            x86_64\nCPU(s):                  4\n"
                    "Model name:              Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\n"
                    "Thread(s) per core:      1\nHypervisor vendor:       KVM")
        if cmd == "ps":
            return PS_AUX if args else PS
        if cmd == "ls":
            return LS_ROOT if self.cwd == "/root" else ""
        if cmd == "cat":
            target = " ".join(args)
            if "cpuinfo" in target:
                return CPUINFO
            if "/etc/passwd" in target:
                return PASSWD
            if "meminfo" in target:
                return "MemTotal:        8141932 kB\nMemFree:         5449124 kB\nMemAvailable:    6631508 kB"
            if "os-release" in target or "issue" in target:
                return 'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"'
            if "version" in target:
                return "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc 11.4.0) #101-Ubuntu SMP"
            return "cat: %s: No such file or directory" % (args[0] if args else "")
        if cmd == "echo":
            text = " ".join(a for a in args if a not in ("-e", "-n"))
            return text
        if cmd in ("wget", "curl", "tftp", "ftpget", "fetch", "lwp-download"):
            await asyncio.sleep(2.5)
            if cmd == "curl":
                return "curl: (28) Failed to connect: Connection timed out"
            return "Resolving... failed: Temporary failure in name resolution."
        if cmd in ("busybox",):
            return "BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary." if not args else \
                "%s: applet not found" % args[0]
        if cmd in ("python", "python3", "perl", "gcc", "make", "docker", "apt", "apt-get", "yum", "scp", "nc",
                   "ncat", "socat", "ssh", "git", "screen", "tmux", "php", "node"):
            return NOT_FOUND % cmd
        if cmd in SILENT:
            return ""
        return NOT_FOUND % cmd


# --------------------------------------------------------------------- ssh server
class Pot(asyncssh.SSHServer):
    def __init__(self):
        self.ip = None
        self.port = 0
        self.conn = None
        self.tries = 0
        self.counted = False
        self.session = uuid.uuid4().hex[:12]
        self.accepted_user = None

    def connection_made(self, conn):
        self.conn = conn
        peer = conn.get_extra_info("peername") or ("?", 0)
        self.ip = peer[0]
        if self.ip.startswith("::ffff:"):
            self.ip = self.ip[7:]
        sock = conn.get_extra_info("sockname") or ("", 0)
        self.port = sock[1]
        conn._sshpot = self  # lets the shell handler find its connection state
        total = sum(_active.values())
        if total >= MAX_CONNS or _active.get(self.ip, 0) >= MAX_PER_IP:
            conn.close()
            return
        _active[self.ip] = _active.get(self.ip, 0) + 1
        self.counted = True

    def connection_lost(self, exc):
        if self.counted:
            _active[self.ip] -= 1
            if _active[self.ip] <= 0:
                _active.pop(self.ip, None)
            if self.tries == 0 and self.ip not in IGNORE_IPS:
                self.log("conn")

    def _client(self):
        try:
            return clip(self.conn.get_extra_info("client_version") or "")
        except Exception:
            return ""

    def _hassh(self):
        try:
            return hassh_of(getattr(self.conn, "_client_kexinit", b""))
        except Exception:
            return ""

    def log(self, kind, **extra):
        rec = {"ip": self.ip, "port": self.port, "kind": kind, "client": self._client(),
               "hassh": self._hassh(), "session": self.session}
        rec.update(extra)
        write(rec)

    def begin_auth(self, username):
        return True  # always require auth

    def password_auth_supported(self):
        return True

    def public_key_auth_supported(self):
        return False

    def kbdint_auth_supported(self):
        return False

    def connection_requested(self, *args):
        return False  # no direct-tcpip forwarding

    def server_requested(self, *args):
        return False  # no remote forwarding

    async def validate_password(self, username, password):
        self.tries += 1
        ignored = self.ip in IGNORE_IPS
        if FAKE_SHELL and not ignored and (username, password) in WEAK:
            self.accepted_user = username
            self.log("login", user=clip(username), **{"pass": clip(password)})
            await asyncio.sleep(0.4)
            return True
        if not ignored:
            self.log("auth", user=clip(username), **{"pass": clip(password)})
        await asyncio.sleep(REJECT_DELAY)
        if self.tries >= MAX_TRIES and self.conn:
            self.conn.close()
        return False


async def handle_session(process):
    """Fake shell / fake exec. Never executes anything."""
    pot = getattr(process.channel.get_connection(), "_sshpot", None)
    user = (pot.accepted_user if pot else None) or "root"
    shell = FakeShell(user)
    started = time.time()
    count = 0

    def record(cmd):
        if pot and pot.ip not in IGNORE_IPS:
            pot.log("cmd", user=clip(user), cmd=clip(cmd, CMD_MAX))

    try:
        if process.command:  # ssh host 'cmd'
            record(process.command)
            out = await shell.run_line(clip(process.command, 4096))
            if out:
                process.stdout.write(out.replace("\n", "\r\n" if process.get_terminal_type() else "\n") + "\n")
            process.exit(0)
            return
        process.stdout.write("Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n"
                             "Last login: Sat Nov 21 22:41:07 2026 from 10.0.0.4\r\n")
        while count < SHELL_MAX_CMDS and time.time() - started < SHELL_MAX_SECONDS:
            process.stdout.write(shell.prompt())
            try:
                line = await asyncio.wait_for(process.stdin.readline(), timeout=SHELL_IDLE)
            except asyncio.TimeoutError:
                break
            if not line:
                break
            line = line.strip()[:2048]
            if not line:
                continue
            count += 1
            record(line)
            try:
                out = await shell.run_line(line)
            except EOFError:
                break
            if out:
                process.stdout.write(out.replace("\n", "\r\n") + "\r\n")
        process.stdout.write("logout\r\n")
    except Exception:
        pass
    try:
        process.exit(0)
    except Exception:
        pass


def host_keys():
    keys = []
    for name, alg in (("ssh_host_ed25519_key", "ssh-ed25519"), ("ssh_host_rsa_key", "ssh-rsa")):
        path = os.path.join(KEY_DIR, name)
        if not os.path.exists(path):
            key = asyncssh.generate_private_key(alg, key_size=3072) if alg == "ssh-rsa" \
                else asyncssh.generate_private_key(alg)
            key.write_private_key(path)
            os.chmod(path, 0o600)
        keys.append(path)
    return keys


async def main():
    keys = host_keys()
    for port in PORTS:
        await asyncssh.create_server(
            Pot, HOST, port,
            server_host_keys=keys,
            server_version=BANNER,
            login_timeout=30,
            process_factory=handle_session,
            sftp_factory=None,
            allow_scp=False,
            agent_forwarding=False,
            x11_forwarding=False,
            reuse_address=True,
        )
    await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
