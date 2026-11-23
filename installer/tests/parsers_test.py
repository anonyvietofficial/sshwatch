"""Parser test: every log source in both rsyslog formats (ISO and traditional).
usage: python3 parsers_test.py  (run from anywhere; imports ../../server/app.py)"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "server"))
os.environ.setdefault("SSHWATCH_CONFIG", "/nonexistent")
import app  # noqa: E402

got = []
app.emit = lambda ts, ip, svc, t, uniq, **kw: got.append((round(ts), ip, svc, t, kw.get("user"), kw.get("detail")))

now = time.localtime()
trad = time.strftime("%b %e %H:%M:%S", now)          # "Nov 23 10:10:53" / "Jan  5 ..."
iso = time.strftime("%Y-%m-%dT%H:%M:%S.123456+07:00", now)
CASES = [
    (app.parse_auth_line, "{T} host sshd[812]: Failed password for root from 45.67.1.2 port 4242 ssh2", "ssh failed root"),
    (app.parse_auth_line, "{T} host sshd[812]: Failed password for invalid user oracle from 45.67.1.3 port 1 ssh2", "ssh failed oracle"),
    (app.parse_auth_line, "{T} host sshd-session[9]: Connection closed by 45.67.1.4 port 22 [preauth]", "ssh probe"),
    (app.parse_mail_line, "{T} host postfix/smtpd[1]: warning: unknown[45.67.1.5]: SASL LOGIN authentication failed: UGFzc3dvcmQ6", "mail failed"),
    (app.parse_mail_line, "{T} host dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<info@x.com>, method=PLAIN, rip=45.67.1.6, lip=1.2.3.4", "mail failed info@***"),
    (app.parse_syslog_line, "{T} host pure-ftpd: (?@45.67.1.7) [WARNING] Authentication failed for user [admin]", "ftp failed admin"),
    (app.parse_scan_line, "{T} host kernel: [123.456] SWSCAN IN=eth0 OUT= MAC=aa SRC=45.67.1.8 DST=1.1.1.1 LEN=44 PROTO=TCP SPT=1 DPT=3389 WINDOW=1 SYN", "scan :3389"),
]
ok = True
for fmt_name, T in (("traditional", trad), ("iso", iso)):
    for fn, tmpl, want in CASES:
        got.clear()
        fn(tmpl.replace("{T}", T) + "\n")
        hit = got[0] if got else None
        good = bool(hit) and abs(hit[0] - time.time()) < 120
        ok &= good
        print("%-4s %-11s %-22s -> %s" % ("PASS" if good else "FAIL", fmt_name, want, hit))
# December line read on Jan 1st must land in the previous year, not 11 months in the future
ts, _ = app.syslog_split("Dec 31 23:59:59 host x: y")
print("PASS" if ts <= time.time() + 86400 else "FAIL", "year rollover ->", time.strftime("%Y-%m-%d", time.localtime(ts)))
print("ALL PASS" if ok else "SOME FAILED")
