#!/usr/bin/env python3
"""
SSHWATCH v4 -- live threat telemetry for one server.

All settings live in /etc/sshwatch/sshwatch.env (written by install.sh); see
sshwatch.env.example for every key and its default.

Sources (all local log files, read-only):
    ssh   honeypot (HONEYPOT_PORTS; passwords, fake-shell logins and commands)
          + real sshd (auth.log, no passwords)
    web   access logs in combined format (WEB_LOGS globs): exploit probes,
          scanner tools, WordPress login brute force
    mail  postfix SASL + dovecot auth failures (mail.log)
    ftp   pure-ftpd auth failures (syslog)
    scan  SYNs to closed TCP ports (nftables log-only rule -> sshwatch-scan.log)
    + fail2ban bans for every jail

Event types: failed (credential attempt), login (fake-shell accepted), cmd
(command typed in fake shell), probe (connect without credentials), attack
(web exploit/scanner request), scan (port scan), ban / unban.

Serves the dashboard on LISTEN (default 127.0.0.1:8787) behind a reverse proxy:
    /                     dashboard
    /api/stats?svc=&range= aggregated JSON (IPs masked)
    /events               Server-Sent Events stream
    /blocklist.txt        plain list of abusive IPs (last 7 days)
    /api/attackers.json   same list with context
"""
import glob
import hashlib
import ipaddress
import json
import os
import queue
import re
import sqlite3
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from collections import OrderedDict, defaultdict
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import maxminddb
except Exception:  # pragma: no cover
    maxminddb = None

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "sshwatch.db")
INDEX_PATH = os.path.join(BASE, "index.html")
EXPLORE_PATH = os.path.join(BASE, "explore.html")
DATA_DIR = os.path.join(BASE, "data")
CONFIG_PATH = os.environ.get("SSHWATCH_CONFIG", "/etc/sshwatch/sshwatch.env")


def load_config():
    cfg = {}
    try:
        with open(CONFIG_PATH) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:
        pass
    return cfg


CFG = load_config()


def cfg_list(key, default=""):
    return [x for x in CFG.get(key, default).replace(",", " ").split() if x]


def cfg_int(key, default):
    try:
        return int(CFG.get(key, default))
    except (TypeError, ValueError):
        return default


def _ips(key):
    out = set()
    for x in cfg_list(key):
        try:
            out.add(str(ipaddress.ip_address(x)))
        except ValueError:
            pass
    return out


_host, _, _port = CFG.get("LISTEN", "127.0.0.1:8787").rpartition(":")
HOST, PORT = (_host.strip("[]") or "127.0.0.1"), (int(_port) if _port.isdigit() else 8787)

AUTH_LOG = CFG.get("AUTH_LOG", "/var/log/auth.log")
F2B_LOG = CFG.get("F2B_LOG", "/var/log/fail2ban.log")
POT_LOG = CFG.get("POT_LOG", "/var/log/sshpot/attempts.jsonl")
MAIL_LOG = CFG.get("MAIL_LOG", "/var/log/mail.log")
SYSLOG = CFG.get("SYSLOG", "/var/log/syslog")
SCAN_LOG = CFG.get("SCAN_LOG", "/var/log/sshwatch-scan.log")
WEB_GLOBS = cfg_list("WEB_LOGS", "/home/*/logs/*.access_log /var/log/nginx/*access*.log "
                                 "/var/log/apache2/*access*.log /var/log/httpd/*access*log")
SHADOW = "/etc/shadow"

BRAND = CFG.get("BRAND", "AnonyViet")[:40] or "AnonyViet"
HONEYPOT_PORTS = [p for p in cfg_list("HONEYPOT_PORTS", "22 2222") if p.isdigit()] or ["22", "2222"]
SELF_IPS = _ips("SELF_IPS")
WHITELIST = {"127.0.0.1", "::1"} | _ips("ADMIN_IPS") | SELF_IPS
TRUSTED_NETS = []
for _n in cfg_list("TRUSTED_NETS", "192.0.64.0/18"):  # default: Automattic/Jetpack xmlrpc
    try:
        TRUSTED_NETS.append(ipaddress.ip_network(_n, strict=False))
    except ValueError:
        pass
MASK_IPS = CFG.get("MASK_IPS", "0").lower() in ("1", "yes", "true")
REDACTED = "[redacted]"
MAX_SUBSCRIBERS = cfg_int("MAX_VIEWERS", 500)     # keep below the reverse proxy's connection limit
MAX_SSE_PER_CLIENT = cfg_int("MAX_STREAMS_PER_IP", 6)
TARGET_FALLBACK = {"cc": "--", "city": "", "lat": 0.0, "lon": 0.0}

SERVICES = ("ssh", "web", "mail", "ftp", "scan")
HOSTILE_TYPES = ("failed", "probe", "attack", "scan", "login", "cmd")
H_SQL = "type IN ('failed','probe','attack','scan','login','cmd')"
CRED_SQL = "type IN ('failed','login')"
RANGES = {"24h": (86400, 24, 3600), "7d": (7 * 86400, 28, 21600), "30d": (30 * 86400, 30, 86400)}
JAIL_SERVICE = {"sshd": "ssh", "recidive": "ssh", "postfix-sasl": "mail", "dovecot": "mail",
                "pure-ftpd": "ftp", "sasl": "mail"}
BAN_SECONDS = {"sshd": 6 * 3600, "recidive": 7 * 24 * 3600}
SCAN_DEDUP = 600          # store at most one scan event per IP per 10 minutes
WEB_CAP_PER_MIN = 60      # store at most N web events per IP per minute


def _page(path):
    """Load a page and apply this server's branding / honeypot ports (all values HTML-escaped)."""
    import html as _html
    with open(path, encoding="utf-8") as f:
        t = f.read()
    ports = HONEYPOT_PORTS
    t = t.replace(":22 :2222", " ".join(":" + p for p in ports))
    t = t.replace("Ports 22 &amp; 2222 are a honeypot", "Port%s %s %s a honeypot" % (
        "s" if len(ports) > 1 else "", " &amp; ".join(ports), "are" if len(ports) > 1 else "is"))
    t = t.replace("AnonyViet", _html.escape(BRAND))
    return t.encode("utf-8")


INDEX_HTML = _page(INDEX_PATH)
EXPLORE_HTML = _page(EXPLORE_PATH)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net "
        "https://static.cloudflareinsights.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; img-src 'self' data:; "
        "connect-src 'self' https://cloudflareinsights.com; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
}


# ---------------------------------------------------------------- helpers
def mask(ip):
    if not MASK_IPS or not ip:
        return ip
    if ":" in ip:
        g = ip.split(":")
        return "%s:%s:x::x" % (g[0], g[1]) if len(g) > 2 else ip
    p = ip.split(".")
    return ip if len(p) != 4 else "%s.x.%s.%s" % (p[0], p[2], p[3])


COMMON_ACCOUNTS = {
    "admin", "administrator", "root", "test", "user", "guest", "info", "support", "webmaster", "postmaster",
    "office", "contact", "sales", "mail", "email", "www", "web", "backup", "demo", "ftp", "ftpuser",
    "anonymous", "upload", "oracle", "ubuntu", "pi", "service", "noreply", "no-reply", "help", "abuse",
    "marketing", "hr", "billing", "account", "accounts", "(empty)", "(smtp)"}


def mask_account(u):
    """Show bot-dictionary names as-is, but never publish a real mailbox/FTP account or its domain."""
    if not u:
        return u
    local, at, _ = u.partition("@")
    shown = local if local.lower() in COMMON_ACCOUNTS else (local[:1] + "***")
    return shown + ("@***" if at else "")


def norm_ip(ip):
    """Canonical public IP string, or None for junk/private/loopback."""
    try:
        a = ipaddress.ip_address(ip.strip("[]"))
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        if a.is_private or a.is_loopback or a.is_unspecified or a.is_link_local:
            return None
        return str(a)
    except Exception:
        return None


URL_RX = re.compile(r"(?i)\b(?:https?|ftp)://[^\s'\"`;|<>)]+|\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}/[^\s'\";|]*")


def _defang_url(m):
    u = m.group(0)
    scheme = ""
    sm = re.match(r"(?i)^(https?|ftp)://", u)
    if sm:
        scheme = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}[sm.group(1).lower()] + "://"
        u = u[sm.end():]
    host, slash, rest = u.partition("/")
    return scheme + host.replace(".", "[.]") + slash + rest


def defang(text):
    """Make URLs/hosts in attacker commands non-clickable: hxxp://evil[.]com/x.sh"""
    return URL_RX.sub(_defang_url, text) if text else text


def iso_ts(s):
    try:
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep",
                                       "Oct", "Nov", "Dec"), 1)}
TRAD_RE = re.compile(r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) (\S+) (.*)$", re.S)


def syslog_split(line):
    """(timestamp, message-after-hostname) for both rsyslog formats, or (None, None).
    ISO / RFC 3339:  2026-11-23T10:10:53.328344+07:00 host sshd[1]: ...   (Ubuntu >= 23.10, Debian >= 12)
    traditional:     Nov 23 10:10:53 host sshd[1]: ...                     (Ubuntu 20.04/22.04, Debian 10/11)"""
    if line[:1].isdigit():
        head, _, rest = line.partition(" ")
        ts = iso_ts(head)
        if ts is None:
            return None, None
        return ts, rest.partition(" ")[2]
    m = TRAD_RE.match(line)
    if not m or m.group(1) not in _MONTHS:
        return None, None
    now = datetime.now()
    try:
        d = datetime(now.year, _MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)),
                     int(m.group(5)))
        if d.timestamp() > time.time() + 86400:  # no year in the line: December lines read in January
            d = d.replace(year=now.year - 1)
    except ValueError:
        return None, None
    return d.timestamp(), m.group(7)


# ---------------------------------------------------------------- geo (offline, DB-IP Lite)
class Geo:
    def __init__(self):
        self.city = self.asn = None
        self.mtime = 0
        self.cache = OrderedDict()
        self.lock = threading.Lock()
        self.reload()

    def _paths(self):
        return os.path.join(DATA_DIR, "dbip-city-lite.mmdb"), os.path.join(DATA_DIR, "dbip-asn-lite.mmdb")

    def reload(self):
        if maxminddb is None:
            return
        cp, ap = self._paths()
        try:
            m = max(os.path.getmtime(cp), os.path.getmtime(ap))
        except OSError:
            return
        if m == self.mtime:
            return False
        try:
            city, asn = maxminddb.open_database(cp), maxminddb.open_database(ap)
        except Exception as e:  # half-written download: try again next round
            print("sshwatch: geoip not loaded yet (%r)" % (e,), flush=True)
            return False
        with self.lock:
            first = self.city is None
            self.city, self.asn = city, asn
            self.mtime = m
            self.cache.clear()
        return first

    def lookup(self, ip):
        with self.lock:
            if ip in self.cache:
                self.cache.move_to_end(ip)
                return self.cache[ip]
        g = {"country": "Unknown", "cc": "", "city": "", "lat": None, "lon": None, "asn": ""}
        try:
            r = self.city.get(ip) if self.city else None
            if r:
                c = r.get("country") or {}
                g["cc"] = c.get("iso_code") or ""
                g["country"] = (c.get("names") or {}).get("en") or "Unknown"
                g["city"] = ((r.get("city") or {}).get("names") or {}).get("en") or ""
                loc = r.get("location") or {}
                g["lat"], g["lon"] = loc.get("latitude"), loc.get("longitude")
            a = self.asn.get(ip) if self.asn else None
            if a:
                g["asn"] = ("AS%s %s" % (a.get("autonomous_system_number", ""),
                                         a.get("autonomous_system_organization", "")))[:60]
        except Exception:
            pass
        with self.lock:
            self.cache[ip] = g
            if len(self.cache) > 50000:
                self.cache.popitem(last=False)
        return g


GEO = Geo()


# ---------------------------------------------------------------- password guard
# Captured passwords are compared with the shadow hashes of accounts that can
# log in; a match is stored as REDACTED and never published.
try:
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        import crypt as _crypt
except Exception:
    _crypt = None
if _crypt is None:
    try:
        import ctypes
        import ctypes.util

        class _LibCrypt:
            """Minimal crypt(3) via libxcrypt for Python >= 3.13 (single caller, serialised)."""
            def __init__(self):
                lib = ctypes.CDLL(ctypes.util.find_library("crypt") or "libcrypt.so.1")
                lib.crypt.restype = ctypes.c_char_p
                lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
                self._fn, self._lock = lib.crypt, threading.Lock()

            def crypt(self, word, salt):
                with self._lock:
                    r = self._fn(word.encode("utf-8", "surrogateescape"), salt.encode())
                return r.decode() if r else None
        _crypt = _LibCrypt()
    except Exception:
        _crypt = None  # no way to compare -> every password is redacted (fail safe)

_shadow = {"ts": 0, "hashes": []}
_pw_verdict = {}


def _login_hashes():
    if time.time() - _shadow["ts"] < 300:
        return _shadow["hashes"]
    shells = {}
    try:
        with open("/etc/passwd") as f:
            for line in f:
                p = line.rstrip("\n").split(":")
                if len(p) >= 7:
                    shells[p[0]] = p[6]
    except Exception:
        pass
    hashes = []
    try:
        with open(SHADOW) as f:
            for line in f:
                p = line.split(":")
                if len(p) < 2 or not p[1].startswith("$"):
                    continue
                if shells.get(p[0], "").endswith(("nologin", "false", "sync")):
                    continue
                hashes.append(p[1])
    except Exception:
        pass
    _shadow.update(ts=time.time(), hashes=hashes)
    return hashes


def safe_password(pw):
    if pw is None:
        return None
    if _crypt is None:
        return REDACTED
    if pw in _pw_verdict:
        return REDACTED if _pw_verdict[pw] else pw
    real = False
    for h in _login_hashes():
        try:
            if _crypt.crypt(pw, h) == h:
                real = True
                break
        except Exception:
            continue
    if len(_pw_verdict) > 20000:
        _pw_verdict.clear()
    _pw_verdict[pw] = real
    if real:
        print("sshwatch: WARNING a captured password matches a real account; redacted", flush=True)
    return REDACTED if real else pw


COMMON_PW = set()
try:
    with open(os.path.join(DATA_DIR, "common-passwords.txt"), errors="replace") as f:
        COMMON_PW = {l.rstrip("\n") for l in f if l.strip()}
except Exception:
    pass


# ---------------------------------------------------------------- db
def db():
    con = sqlite3.connect(DB_PATH, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA temp_store=MEMORY")  # GROUP BY scratch tables stay off the disk
    return con


def init_db():
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS events(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL NOT NULL, ip TEXT NOT NULL, user TEXT, type TEXT NOT NULL,
        jail TEXT, country TEXT, cc TEXT, city TEXT, lat REAL, lon REAL,
        uniq TEXT UNIQUE);
    CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS scan_ports(hour INTEGER, port INTEGER, count INTEGER,
        PRIMARY KEY(hour, port));
    CREATE TABLE IF NOT EXISTS scan_hours(hour INTEGER PRIMARY KEY, count INTEGER);
    CREATE TABLE IF NOT EXISTS abuse_reports(ip TEXT PRIMARY KEY, ts REAL);
    CREATE TABLE IF NOT EXISTS agg_ip(ip TEXT PRIMARY KEY, first REAL, last REAL, days INTEGER,
        total INTEGER, n_failed INTEGER, n_probe INTEGER, n_attack INTEGER, n_scan INTEGER,
        n_login INTEGER, n_cmd INTEGER, n_ban INTEGER, svc INTEGER, cc TEXT, country TEXT, city TEXT,
        asn TEXT, lastday INTEGER);
    CREATE TABLE IF NOT EXISTS agg_key(kind TEXT, svc TEXT, key TEXT, key2 TEXT, count INTEGER,
        ips INTEGER, first REAL, last REAL, PRIMARY KEY(kind, svc, key, key2)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS agg_key_ip(kind TEXT, svc TEXT, key TEXT, key2 TEXT, ip TEXT,
        PRIMARY KEY(kind, svc, key, key2, ip)) WITHOUT ROWID;
    """)
    for col in ("asn", "password", "client", "service", "detail", "hassh"):
        try:
            con.execute("ALTER TABLE events ADD COLUMN %s TEXT" % col)
        except sqlite3.OperationalError:
            pass
    con.execute("UPDATE events SET service='ssh' WHERE service IS NULL")
    for sql in ("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)",
                "CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip)",
                "CREATE INDEX IF NOT EXISTS idx_events_type_ts ON events(type, ts)",
                "CREATE INDEX IF NOT EXISTS idx_events_svc_ts ON events(service, ts)",
                "CREATE INDEX IF NOT EXISTS idx_agg_key_count ON agg_key(kind, count)",
                "CREATE INDEX IF NOT EXISTS idx_agg_key_last ON agg_key(kind, last)",
                "CREATE INDEX IF NOT EXISTS idx_agg_ip_total ON agg_ip(total)",
                "CREATE INDEX IF NOT EXISTS idx_agg_ip_last ON agg_ip(last)"):
        con.execute(sql)
    con.commit()
    con.close()


def meta_get(k):
    con = db()
    row = con.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    con.close()
    return row["v"] if row else None


def meta_set(k, v):
    con = db()
    con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES(?, ?)", (k, v))
    con.commit()
    con.close()


def regeo_all():
    """One-time: move every stored IP to the offline DB-IP data."""
    if meta_get("geo_v3") or GEO.city is None:
        return
    con = db()
    ips = [r["ip"] for r in con.execute("SELECT DISTINCT ip FROM events")]
    for ip in ips:
        g = GEO.lookup(ip)
        con.execute("UPDATE events SET country=?, cc=?, city=?, lat=?, lon=?, asn=? WHERE ip=?",
                    (g["country"], g["cc"], g["city"], g["lat"], g["lon"], g["asn"], ip))
    con.commit()
    con.close()
    meta_set("geo_v3", "1")


# ---------------------------------------------------------------- live fan-out
subscribers = set()
sub_lock = threading.Lock()


def broadcast(obj):
    data = "data: %s\n\n" % json.dumps(obj, ensure_ascii=False)
    with sub_lock:
        for q in list(subscribers):
            try:
                q.put_nowait(data)
            except Exception:
                subscribers.discard(q)


def event_dict(row):
    d = {k: row[k] for k in ("id", "ts", "user", "type", "jail", "country", "cc", "city", "lat",
                             "lon", "asn", "client", "hassh")}
    d["ip"] = mask(row["ip"])
    d["svc"] = row["service"]
    d["pass"] = row["password"]
    d["detail"] = defang(row["detail"]) if row["type"] == "cmd" else row["detail"]
    if row["service"] == "web" and row["type"] != "ban":
        d["jail"] = None  # site name stays private
    return d


# ---------------------------------------------------------------- alerts (optional)
_alert_seen = {}


def telegram(text):
    tok, chat = CFG.get("TELEGRAM_BOT_TOKEN"), CFG.get("TELEGRAM_CHAT_ID")
    if not tok or not chat:
        return

    def send():
        try:
            data = urllib.parse.urlencode({"chat_id": chat, "text": text[:3500],
                                           "disable_web_page_preview": "true"}).encode()
            urllib.request.urlopen("https://api.telegram.org/bot%s/sendMessage" % tok, data, timeout=10)
        except Exception:
            pass
    threading.Thread(target=send, daemon=True).start()


def alert_once(key, ttl, text):
    now = time.time()
    if now - _alert_seen.get(key, 0) < ttl:
        return
    _alert_seen[key] = now
    if len(_alert_seen) > 20000:
        _alert_seen.clear()
    telegram(text)


_burst = defaultdict(list)


def alerts_for(ev):
    t, ip = ev["type"], ev["ip"]
    where = "%s %s" % (ev.get("cc") or "??", (ev.get("asn") or "")[:40])
    if t == "login":
        alert_once("login:" + ip, 3600, "SSHWATCH: fake-shell login %s:%s from %s (%s)" % (
            ev.get("user"), ev.get("password"), mask(ip), where))
    elif t == "cmd":
        for u in URL_RX.findall(ev.get("detail") or ""):
            alert_once("url:" + u, 86400 * 30, "SSHWATCH: new malware URL %s from %s (%s)" % (
                defang(u), mask(ip), where))
    elif t == "failed":
        now = time.time()
        arr = [x for x in _burst[ip] if now - x < 60]
        arr.append(now)
        _burst[ip] = arr
        if len(arr) >= 30:
            alert_once("burst:" + ip, 3600, "SSHWATCH: burst %d %s attempts/min from %s (%s)" % (
                len(arr), ev["service"], mask(ip), where))
        if len(_burst) > 50000:
            _burst.clear()


# ---------------------------------------------------------------- writer
write_q = queue.Queue(maxsize=50000)
_last_scan = {}
_web_rate = defaultdict(list)


def emit(ts, ip, service, etype, uniq, user=None, password=None, client=None, hassh=None,
         jail=None, detail=None, port=None):
    ip = norm_ip(ip) if ip else None
    if not ip or ip in WHITELIST:
        return
    try:
        write_q.put_nowait(dict(ts=ts, ip=ip, service=service, type=etype, uniq=uniq, user=user,
                                password=password, client=client, hassh=hassh, jail=jail,
                                detail=detail, port=port))
    except queue.Full:
        pass


def writer():
    con = db()
    while True:
        batch = [write_q.get()]
        deadline = time.time() + 0.4
        while len(batch) < 500 and time.time() < deadline:
            try:
                batch.append(write_q.get(timeout=max(0.01, deadline - time.time())))
            except queue.Empty:
                break
        out = []
        try:
            for ev in batch:
                row_id = store(con, ev)
                if row_id:
                    out.append(row_id)
            con.commit()
            if out:
                q = ",".join("?" * len(out))
                rows = con.execute("SELECT * FROM events WHERE id IN (%s) ORDER BY ts" % q, out).fetchall()
                now = time.time()
                for r in rows:
                    if now - r["ts"] < 600:
                        broadcast({"kind": "event", "event": event_dict(r)})
        except Exception as e:
            print("sshwatch: writer error %r" % (e,), flush=True)
            try:
                con.rollback()
            except Exception:
                pass


def store(con, ev):
    ts, ip = ev["ts"], ev["ip"]
    if ev["type"] == "scan":
        hour = int(ts // 3600) * 3600
        con.execute("INSERT INTO scan_ports(hour, port, count) VALUES(?,?,1) ON CONFLICT(hour, port)"
                    " DO UPDATE SET count=count+1", (hour, ev["port"] or 0))
        con.execute("INSERT INTO scan_hours(hour, count) VALUES(?,1) ON CONFLICT(hour)"
                    " DO UPDATE SET count=count+1", (hour,))
        if ts - _last_scan.get(ip, 0) < SCAN_DEDUP:
            return None
        _last_scan[ip] = ts
        if len(_last_scan) > 200000:
            _last_scan.clear()
    elif ev["service"] == "web":
        arr = [x for x in _web_rate[ip] if ts - x < 60]
        if len(arr) >= WEB_CAP_PER_MIN:
            _web_rate[ip] = arr
            return None
        arr.append(ts)
        _web_rate[ip] = arr
        if len(_web_rate) > 100000:
            _web_rate.clear()
    g = GEO.lookup(ip)
    pw = safe_password(ev["password"])
    cur = con.execute(
        "INSERT OR IGNORE INTO events(ts, ip, user, type, jail, country, cc, city, lat, lon, asn,"
        " password, client, service, detail, hassh, uniq) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, ip, ev["user"], ev["type"], ev["jail"], g["country"], g["cc"], g["city"], g["lat"],
         g["lon"], g["asn"], pw, ev["client"], ev["service"], ev["detail"], ev["hassh"], ev["uniq"]))
    if not cur.rowcount:
        return None
    agg_event(con, dict(ts=ts, ip=ip, service=ev["service"], type=ev["type"], user=ev["user"],
                        password=pw, detail=ev["detail"], client=ev["client"], hassh=ev["hassh"],
                        jail=ev["jail"], cc=g["cc"], country=g["country"], city=g["city"], asn=g["asn"]))
    if time.time() - ts < 600:
        alerts_for(dict(ev, password=pw, cc=g["cc"], asn=g["asn"]))
    return cur.lastrowid


# ---------------------------------------------------------------- permanent archive (explorer)
# Raw events are kept forever. These aggregate tables are updated with every stored event so the
# explorer can list *every* IP / combo / path / command ... instantly, however big the history gets.
SVC_BIT = {"ssh": 1, "web": 2, "mail": 4, "ftp": 8, "scan": 16}
AGG_KINDS = ("method", "combo", "user", "pass", "path", "cmd", "url", "tool", "ua", "port",
             "client", "hassh", "country", "asn")

WEB_METHODS = [(n, re.compile(r, re.I)) for n, r in (
    ("Secret/config file leak (.env, wp-config, keys)",
     r"/\.env|wp-config|/config\.(?:json|ya?ml)|/\.aws/|/\.ssh/|/\.htpasswd|/\.docker|/\.vscode/|debug\.log"),
    ("Source repo exposure (.git / .svn)", r"/\.git/|/\.svn/|/\.ds_store"),
    ("PHPUnit eval-stdin RCE (CVE-2017-9841)", r"phpunit|eval-stdin"),
    ("Log4Shell JNDI injection", r"\$\{jndi:"),
    ("Path traversal / local file read", r"\.\./|%2e%2e|/etc/passwd|/proc/self"),
    ("SQL injection", r"union(?:\s|%20|\+)+select|sleep\(\d"),
    ("XSS probe", r"<script|%3cscript"),
    ("Command injection", r"/bin/(?:ba)?sh"),
    ("Webshell hunting", r"/(?:shell|cmd|c99|r57|wso|alfa|webshell|xleet|priv8|bypass)\w*\.php|/\.well-known/\w+\.php"),
    ("Database admin panel probe", r"phpmyadmin|/pma/|/myadmin|/adminer"),
    ("Backup / database dump download", r"\.(?:sql|zip|tar\.gz|tgz|rar|bak|old|swp)(?:\?|$)"),
    ("WordPress installer hijack", r"setup-config\.php|wp-admin/install\.php"),
    ("phpinfo disclosure", r"/info\.php|/phpinfo"),
    ("CGI / router & IoT exploit", r"/cgi-bin/|/boaform|/hnap1"),
    ("Java app exploit (Actuator, Solr, Jenkins, Tomcat, GeoServer)",
     r"/actuator|/solr/|/jenkins|/manager/html|/geoserver"),
    ("Exchange / OWA probe", r"/owa/|autodiscover"),
    ("Apache server-status leak", r"/server-status"),
)]
CMD_METHODS = [(n, re.compile(r, re.I)) for n, r in (
    ("Shell: malware download (wget/curl/tftp)", r"\b(?:wget|curl|tftp|ftpget|lwp-download)\b"),
    ("Shell: find writable/executable dir to drop malware", r"test_exec|/dev/shm|chmod\s+\+x|\bwdir="),
    ("Shell: honeypot / sandbox detection", r"check_[0-9a-f]{16,}|\$\(\(\d+\s*\*|\becho\s+xsec\b|_transport_done"),
    ("Shell: SSH key implant (persistence)", r"authorized_keys"),
    ("Shell: cron / service persistence", r"crontab|/etc/cron|systemctl\s+enable|rc\.local"),
    ("Shell: password / account change", r"\bpasswd\b|chpasswd|usermod|useradd"),
    ("Shell: crypto-miner", r"xmrig|minerd|stratum\+|monero|cryptonight|nicehash"),
    ("Shell: anti-forensics (wipe history/logs)", r"history\s+-c|HISTFILE|bash_history|/var/log"),
    ("Shell: kill competing malware", r"\bpkill\b|\bkillall\b|kill\s+-9"),
    ("Shell: GPU recon (looking for mining hardware)", r"lspci|nvidia-smi|3D controller"),
    ("Shell: system recon", r"uname|cpuinfo|nproc|\bfree\b|lscpu|whoami|\bid\b|uptime|ifconfig|\bip\s+a|\bls\b|\bps\b|\bdf\b|hostname|\becho\b|\bcat\b"),
)]


def attack_method(svc, etype, user, detail, jail):
    if svc == "scan":
        return "TCP port scan"
    if svc == "ftp":
        return "FTP password brute-force"
    if svc == "mail":
        return "SMTP AUTH brute-force" if user == "(smtp)" else "IMAP/POP3 password brute-force"
    if svc == "web":
        if etype == "failed":
            return "XML-RPC brute-force" if user == "xmlrpc" else "WordPress login brute-force"
        for name, rx in WEB_METHODS:
            if rx.search(detail or ""):
                return name
        return "Automated vulnerability scanner" if user else "Web exploit probe (other)"
    if etype == "failed":
        return "SSH password brute-force (honeypot)" if jail == "honeypot" else "SSH brute-force (real sshd)"
    if etype == "probe":
        return "SSH probe / banner grab"
    if etype == "login":
        return "Fake-shell login (weak password accepted)"
    if etype == "cmd":
        for name, rx in CMD_METHODS:
            if rx.search(detail or ""):
                return name
        if re.match(r"^\s*(?:for|if|then|else|fi|do|done|break|exit|cd|rm|touch)\b", detail or ""):
            return "Shell: script step (multi-line dropper)"
        return "Shell: other command"
    return None


def agg_event(con, r):
    """Fold one stored event (a dict/row with the events-table columns) into the permanent aggregates."""
    ts, ip, svc, t = r["ts"], r["ip"], r["service"] or "ssh", r["type"]
    if t not in HOSTILE_TYPES and t != "ban":
        return
    day = int(ts // 86400)
    hostile = 1 if t in HOSTILE_TYPES else 0
    con.execute(
        "INSERT INTO agg_ip(ip, first, last, days, total, n_failed, n_probe, n_attack, n_scan, n_login,"
        " n_cmd, n_ban, svc, cc, country, city, asn, lastday) VALUES(?,?,?,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        " ON CONFLICT(ip) DO UPDATE SET first=MIN(first, excluded.first), last=MAX(last, excluded.last),"
        " days=days + (excluded.lastday > lastday), lastday=MAX(lastday, excluded.lastday),"
        " total=total+excluded.total, n_failed=n_failed+excluded.n_failed, n_probe=n_probe+excluded.n_probe,"
        " n_attack=n_attack+excluded.n_attack, n_scan=n_scan+excluded.n_scan,"
        " n_login=n_login+excluded.n_login, n_cmd=n_cmd+excluded.n_cmd, n_ban=n_ban+excluded.n_ban,"
        " svc=svc | excluded.svc, cc=COALESCE(excluded.cc, cc), country=COALESCE(excluded.country, country),"
        " city=COALESCE(excluded.city, city), asn=COALESCE(excluded.asn, asn)",
        (ip, ts, ts, hostile, int(t == "failed"), int(t == "probe"), int(t == "attack"), int(t == "scan"),
         int(t == "login"), int(t == "cmd"), int(t == "ban"), SVC_BIT.get(svc, 0) if hostile else 0,
         r["cc"], r["country"], r["city"], r["asn"], day))
    if not hostile:
        return
    keys = []
    m = attack_method(svc, t, r["user"], r["detail"], r["jail"])
    if m:
        keys.append(("method", m, ""))
    if r["cc"]:
        keys.append(("country", r["cc"], r["country"] or ""))
    if r["asn"]:
        keys.append(("asn", r["asn"], ""))
    if t in ("failed", "login"):
        if r["user"] and svc != "web":
            keys.append(("user", r["user"], ""))
        if r["password"] is not None:
            keys.append(("pass", r["password"], ""))
            keys.append(("combo", r["user"] or "", r["password"]))
    if svc == "web" and r["detail"]:
        keys.append(("path", r["detail"], ""))
        if r["client"]:
            keys.append(("ua", r["client"], ""))
        if r["user"] and t == "attack":
            keys.append(("tool", r["user"], ""))
    if t == "cmd" and r["detail"]:
        keys.append(("cmd", r["detail"], ""))
        for u in URL_RX.findall(r["detail"]):
            keys.append(("url", u[:500], ""))
    if t == "scan" and r["detail"]:
        keys.append(("port", r["detail"].lstrip(":"), ""))
    if svc == "ssh" and r["client"]:
        keys.append(("client", r["client"], ""))
        if r["hassh"]:
            keys.append(("hassh", r["hassh"], r["client"]))
    for kind, key, key2 in keys:
        new_ip = con.execute("INSERT OR IGNORE INTO agg_key_ip(kind, svc, key, key2, ip) VALUES(?,?,?,?,?)",
                             (kind, svc, key, key2, ip)).rowcount
        con.execute(
            "INSERT INTO agg_key(kind, svc, key, key2, count, ips, first, last) VALUES(?,?,?,?,1,?,?,?)"
            " ON CONFLICT(kind, svc, key, key2) DO UPDATE SET count=count+1, ips=ips+excluded.ips,"
            " first=MIN(first, excluded.first), last=MAX(last, excluded.last)",
            (kind, svc, key, key2, new_ip, ts, ts))


def rebuild_aggregates():
    if meta_get("agg_v2") == "done":
        return
    con = db()
    con.execute("DELETE FROM agg_ip")
    con.execute("DELETE FROM agg_key")
    con.execute("DELETE FROM agg_key_ip")
    n = 0
    for r in con.execute("SELECT * FROM events ORDER BY id").fetchall():
        agg_event(con, r)
        n += 1
    con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('agg_v2', 'done')")
    con.commit()
    con.close()
    print("sshwatch: archive aggregates rebuilt from %d events" % n, flush=True)


def uniq_of(prefix, line):
    return prefix + hashlib.sha1(line.strip().encode("utf-8", "replace")).hexdigest()


# ---------------------------------------------------------------- parsers
IPRX = r"([0-9a-fA-F:.]+)"
FAILED_RE = re.compile(r"Failed \S+ for (?:invalid user )?(\S*)\s+from " + IPRX)
MAXAUTH_RE = re.compile(r"maximum authentication attempts exceeded for (?:invalid user )?(\S*)\s+from " + IPRX)
PROBE_RES = [
    re.compile(r"^Connection (?:closed|reset) by " + IPRX + r" port \d+ \[preauth\]"),
    re.compile(r"^Did not receive identification string from " + IPRX),
    re.compile(r"^Unable to negotiate with " + IPRX),
    re.compile(r"^banner exchange: Connection from " + IPRX),
    re.compile(r"^Timeout before authentication for (?:connection from )?" + IPRX),
]
AUTH_LINE_RE = re.compile(r"^sshd(?:-session)?\[\d+\]: (.*)$", re.S)
F2B_RE = re.compile(r"\[([\w-]+)\] (Ban|Unban) " + IPRX)
POSTFIX_RE = re.compile(r"postfix/\S+\[\d+\]: warning: [^\[\s]*\[" + IPRX + r"\]: SASL (\S+) authentication failed")
DOVECOT_RE = re.compile(r"dovecot(?:\[\d+\])?: (\w+)-login: .*?\(auth failed[^)]*\).*?user=<([^>]*)>.*?rip=" + IPRX)
FTP_RE = re.compile(r"pure-ftpd(?:\[\d+\])?: \(\?@([^)]+)\) \[WARNING\] Authentication failed for user \[([^\]]*)\]")
SCAN_RE = re.compile(r"SWSCAN .*?SRC=" + IPRX + r" .*?PROTO=TCP .*?DPT=(\d+)")
WEB_RE = re.compile(r'^"?(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"')

WEB_ATTACK_RX = re.compile(r"""(?ix)
    /\.env(?:[./?]|$) | /\.git/ | /\.svn/ | /\.aws/ | /\.ssh/ | /\.docker | /\.vscode/ | /\.ds_store
  | wp-config\.php | /phpmyadmin | /pma/ | /myadmin | /adminer | /vendor/phpunit | eval-stdin\.php
  | /cgi-bin/ | \.\./ | %2e%2e | /etc/passwd | /proc/self | /actuator | /solr/ | /boaform | /hnap1
  | /(?:shell|cmd|c99|r57|wso|alfa|webshell|xleet|priv8|bypass)\w*\.php | /server-status
  | /owa/ | /autodiscover/autodiscover\.xml | /manager/html | /geoserver | /jenkins
  | /setup-config\.php | /wp-admin/install\.php | /info\.php | /phpinfo | /\.well-known/\w+\.php
  | union(?:\s|%20|\+)+select | sleep\(\d | <script | %3cscript | /bin/(?:ba)?sh | \$\{jndi:
  | /(?:backup|db|database|dump|site|www|wordpress|old)\.(?:sql|zip|tar\.gz|tgz|rar|bak)
  | \.(?:bak|old|swp|sql)$ | /config\.(?:json|ya?ml) | /\.htpasswd | /wp-content/debug\.log
""")
TOOL_RX = re.compile(r"(?i)(sqlmap|nikto|nuclei|zgrab|masscan|nmap|wpscan|dirbuster|gobuster|ffuf|"
                     r"feroxbuster|acunetix|netsparker|openvas|whatweb|httpx|l9explore|l9tcpid|leakix|"
                     r"censysinspect|expanse|fuzz faster|jaeles|xray|hello, world)")


def parse_auth_line(line):
    ts, rest = syslog_split(line)
    if ts is None:
        return
    m = AUTH_LINE_RE.match(rest)
    if not m:
        return
    msg = m.group(1)
    fm = FAILED_RE.search(msg) or MAXAUTH_RE.search(msg)
    if fm:
        emit(ts, fm.group(2), "ssh", "failed", uniq_of("a:", line), user=fm.group(1)[:64] or "(empty)",
             detail="sshd")
        return
    for rx in PROBE_RES:
        pm = rx.search(msg)
        if pm:
            emit(ts, pm.group(1), "ssh", "probe", uniq_of("a:", line), detail="sshd")
            return


def parse_pot_line(line):
    try:
        r = json.loads(line)
        ts, ip = float(r["ts"]), str(r["ip"])
    except Exception:
        return
    kind = r.get("kind")
    common = dict(client=str(r.get("client") or "")[:255] or None,
                  hassh=str(r.get("hassh") or "")[:32] or None, jail="honeypot",
                  detail="honeypot :%s" % r.get("port", 22))
    u = uniq_of("p:", line)
    if kind == "auth":
        emit(ts, ip, "ssh", "failed", u, user=str(r.get("user") or "")[:64] or "(empty)",
             password=str(r.get("pass") or "")[:64], **common)
    elif kind == "login":
        emit(ts, ip, "ssh", "login", u, user=str(r.get("user") or "")[:64],
             password=str(r.get("pass") or "")[:64], **common)
    elif kind == "cmd":
        common["detail"] = str(r.get("cmd") or "")[:2048]
        emit(ts, ip, "ssh", "cmd", u, user=str(r.get("user") or "")[:64], **common)
    elif kind == "conn":
        emit(ts, ip, "ssh", "probe", u, **common)


def parse_f2b_line(line):
    m = F2B_RE.search(line)
    if not m:
        return
    try:
        ts = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S").timestamp()
    except Exception:
        return
    jail, action, ip = m.group(1), m.group(2), m.group(3)
    emit(ts, ip, JAIL_SERVICE.get(jail, "ssh"), "ban" if action == "Ban" else "unban",
         uniq_of("f:", line), jail=jail)


def parse_mail_line(line):
    ts, _ = syslog_split(line)
    if ts is None:
        return
    m = POSTFIX_RE.search(line)
    if m:
        emit(ts, m.group(1), "mail", "failed", uniq_of("m:", line), user="(smtp)",
             detail="SMTP AUTH %s" % m.group(2)[:12])
        return
    m = DOVECOT_RE.search(line)
    if m:
        emit(ts, m.group(3), "mail", "failed", uniq_of("m:", line), user=mask_account(m.group(2)[:64]) or "(empty)",
             detail="%s login" % m.group(1).upper()[:10])


def parse_syslog_line(line):
    if "pure-ftpd" not in line:
        return
    m = FTP_RE.search(line)
    if not m:
        return
    ts, _ = syslog_split(line)
    host = m.group(1)
    ip = norm_ip(host)
    if not ip:
        d = re.search(r"(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})", host)
        ip = norm_ip(".".join(d.groups())) if d else None
    if ts and ip:
        emit(ts, ip, "ftp", "failed", uniq_of("t:", line), user=mask_account(m.group(2)[:64]) or "(empty)",
             detail="FTP login")


def parse_scan_line(line):
    m = SCAN_RE.search(line)
    if not m:
        return
    ts, _ = syslog_split(line)
    if ts is None:
        return
    port = int(m.group(2))
    emit(ts, m.group(1), "scan", "scan", uniq_of("s:", line), detail=":%d" % port, port=port)


def web_ts(s):
    try:
        return datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except Exception:
        return None


def parse_web_line(line, site):
    m = WEB_RE.match(line)
    if not m:
        return
    ip, tstr, method, path, status, ua = m.groups()
    ipn = norm_ip(ip)
    if not ipn or ipn in WHITELIST:
        return
    ts = web_ts(tstr)
    if ts is None:
        return
    status = int(status)
    path_l = path[:2000]
    bare = path_l.split("?", 1)[0].lower()
    tool = TOOL_RX.search(ua or "")
    tool = tool.group(1).lower() if tool else None
    detail = ("%s %s" % (method[:8], path_l))[:2048]
    u = uniq_of("w:", line)
    if method == "POST" and bare.endswith("/wp-login.php") and status == 200:
        emit(ts, ipn, "web", "failed", u, user="wp-login", detail="POST /wp-login.php",
             client=(ua or "")[:512], jail=site[:60])
        return
    if method == "POST" and bare.endswith("/xmlrpc.php"):
        a = ipaddress.ip_address(ipn)
        if any(a in n for n in TRUSTED_NETS):
            return
        emit(ts, ipn, "web", "failed", u, user="xmlrpc", detail="POST /xmlrpc.php",
             client=(ua or "")[:512], jail=site[:60])
        return
    if WEB_ATTACK_RX.search(path_l) or tool:
        emit(ts, ipn, "web", "attack", u, user=tool, detail=detail, client=(ua or "")[:512],
             jail=site[:60])


# ---------------------------------------------------------------- log followers
def backfill(path, handler, key):
    if meta_get(key):
        return
    try:
        with open(path, "r", errors="replace") as f:
            for line in f:
                try:
                    handler(line)
                except Exception:
                    pass
    except Exception:
        pass
    meta_set(key, "1")


def follow(path, handler):
    """tail -F: survives logrotate (rename or truncate) and partial writes."""
    first = True
    while True:
        try:
            with open(path, "r", errors="replace") as f:
                ino = os.fstat(f.fileno()).st_ino
                if first:
                    f.seek(0, 2)
                first = False
                buf = ""
                while True:
                    chunk = f.readline()
                    if chunk:
                        buf += chunk
                        if buf.endswith("\n"):
                            try:
                                handler(buf)
                            except Exception:
                                pass
                            buf = ""
                        continue
                    time.sleep(0.4)
                    try:
                        st = os.stat(path)
                    except FileNotFoundError:
                        continue
                    if st.st_ino != ino or st.st_size < f.tell():
                        break
        except FileNotFoundError:
            first = False  # read a file that appears later from its start
            time.sleep(3)
        except Exception:
            time.sleep(3)


def follow_web():
    """Tail every site's access log in one thread; picks up new sites every minute."""
    files = {}  # path -> [fh, inode, buf, site]
    last_scan = 0
    while True:
        now = time.time()
        if now - last_scan > 60:
            last_scan = now
            for p in sorted({x for g in WEB_GLOBS for x in glob.glob(g)}):
                if p not in files:
                    try:
                        fh = open(p, "r", errors="replace")
                        fh.seek(0, 2)
                        site = os.path.basename(p).replace(".access_log", "").replace(".log", "")
                        files[p] = [fh, os.fstat(fh.fileno()).st_ino, "", site]
                    except Exception:
                        pass
        idle = True
        for p, st in list(files.items()):
            fh = st[0]
            for _ in range(2000):
                chunk = fh.readline()
                if not chunk:
                    break
                idle = False
                st[2] += chunk
                if st[2].endswith("\n"):
                    try:
                        parse_web_line(st[2], st[3])
                    except Exception:
                        pass
                    st[2] = ""
            try:
                s = os.stat(p)
                if s.st_ino != st[1] or s.st_size < fh.tell():
                    fh.close()
                    nfh = open(p, "r", errors="replace")
                    files[p] = [nfh, os.fstat(nfh.fileno()).st_ino, "", st[3]]
            except FileNotFoundError:
                fh.close()
                files.pop(p, None)
            except Exception:
                pass
        if idle:
            time.sleep(0.5)


# ---------------------------------------------------------------- fail2ban state
_ban_cache = {"ts": 0, "list": []}


def banned_now():
    if time.time() - _ban_cache["ts"] < 10:
        return _ban_cache["list"]
    result = []
    try:
        out = subprocess.run(["fail2ban-client", "status"], capture_output=True, text=True, timeout=6).stdout
        jails = []
        for line in out.splitlines():
            if "Jail list" in line:
                jails = [j.strip() for j in line.split(":", 1)[1].split(",") if j.strip()]
    except Exception:
        jails = []
    con = db()
    for jail in jails:
        ips = []
        try:
            out = subprocess.run(["fail2ban-client", "status", jail], capture_output=True, text=True,
                                 timeout=6).stdout
            for line in out.splitlines():
                if "Banned IP list" in line:
                    ips = line.split(":", 1)[1].split()
        except Exception:
            pass
        for ip in ips:
            row = con.execute("SELECT ts FROM events WHERE ip=? AND type='ban' AND jail=? ORDER BY ts DESC"
                              " LIMIT 1", (ip, jail)).fetchone()
            g = GEO.lookup(ip)
            since = row["ts"] if row else time.time()
            result.append({"ip": mask(ip), "jail": jail, "svc": JAIL_SERVICE.get(jail, "ssh"),
                           "since": since, "until": since + BAN_SECONDS.get(jail, 3600),
                           "country": g["country"], "cc": g["cc"], "asn": g["asn"]})
    con.close()
    result.sort(key=lambda r: -r["since"])
    _ban_cache.update(ts=time.time(), list=result, running=bool(jails))
    return result


_target = {}


def target_location():
    if _target:
        return _target
    t = cfg_list("TARGET")  # optional override: TARGET="JP Tokyo 35.6 139.7"
    if len(t) >= 4:
        try:
            _target.update(cc=t[0][:2].upper(), city=" ".join(t[1:-2]), lat=float(t[-2]), lon=float(t[-1]))
            return _target
        except ValueError:
            pass
    for ip in sorted(SELF_IPS, key=lambda x: ":" in x):  # prefer IPv4
        g = GEO.lookup(ip)
        if g.get("lat") is not None:
            _target.update(cc=g["cc"] or "--", city=g["city"] or "", lat=g["lat"], lon=g["lon"])
            return _target
    return TARGET_FALLBACK


# ---------------------------------------------------------------- analytics
def client_family(c):
    c = (c or "").lower()
    for key, name in (("libssh2", "libssh2"), ("libssh", "libssh"), ("paramiko", "paramiko (Python)"),
                      ("asyncssh", "AsyncSSH (Python)"), ("ssh-2.0-go", "Go x/crypto"),
                      ("putty", "PuTTY"), ("dropbear", "Dropbear"), ("jsch", "JSch (Java)"),
                      ("russh", "russh (Rust)"), ("zgrab", "ZGrab scanner"), ("nmap", "Nmap"),
                      ("openssh", "OpenSSH"), ("sshj", "sshj (Java)")):
        if key in c:
            return name
    return "other" if c else "unknown"


_stats_cache = {}
_stats_lock = threading.Lock()
_stats_key_locks = defaultdict(threading.Lock)
_slow_cache = {}


def stats(svc="all", rng="24h"):
    key = (svc, rng)
    ttl = 3 if rng == "24h" else 20
    with _stats_lock:
        hit = _stats_cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
    with _stats_lock:
        klock = _stats_key_locks[key]
    with klock:  # one computation per key at a time; everyone else gets the fresh result
        with _stats_lock:
            hit = _stats_cache.get(key)
            if hit and time.time() - hit[0] < ttl:
                return hit[1]
        data = compute_stats(svc, rng)
        with _stats_lock:
            _stats_cache[key] = (time.time(), data)
        return data


def slow(key, ttl, fn):
    hit = _slow_cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    v = fn()
    _slow_cache[key] = (time.time(), v)
    return v


def compute_stats(svc, rng):
    span, nb, bsize = RANGES[rng]
    con = db()
    now = time.time()
    since = now - span
    SV = "" if svc == "all" else " AND service='%s'" % svc  # svc is validated against SERVICES
    q = lambda sql, args=(): con.execute(sql, args).fetchone()[0]
    rows = lambda sql, args=(): con.execute(sql, args).fetchall()
    s = {"svc": svc, "range": rng, "server_time": now, "since": since}
    s["hostile"] = q("SELECT COUNT(*) FROM events WHERE %s%s AND ts>=?" % (H_SQL, SV), (since,))
    s["attempts"] = q("SELECT COUNT(*) FROM events WHERE %s%s AND ts>=?" % (CRED_SQL, SV), (since,))
    s["probes"] = q("SELECT COUNT(*) FROM events WHERE type IN ('probe','attack','scan')%s AND ts>=?" % SV, (since,))
    s["logins"] = q("SELECT COUNT(*) FROM events WHERE type='login'%s AND ts>=?" % SV, (since,))
    s["cmd_total"] = q("SELECT COUNT(*) FROM events WHERE type='cmd'%s AND ts>=?" % SV, (since,))
    s["unique_ips"] = q("SELECT COUNT(DISTINCT ip) FROM events WHERE %s%s AND ts>=?" % (H_SQL, SV), (since,))
    s["new_ips"] = slow(("new", svc, rng), 60, lambda: q(
        "SELECT COUNT(*) FROM (SELECT ip, MIN(ts) AS m FROM events WHERE %s%s GROUP BY ip HAVING m>=?)"
        % (H_SQL, SV), (since,)))
    s["returning_ips"] = max(0, s["unique_ips"] - s["new_ips"])
    s["unique_countries"] = q("SELECT COUNT(DISTINCT cc) FROM events WHERE %s%s AND ts>=? AND cc<>''"
                              % (H_SQL, SV), (since,))
    s["unique_asns"] = q("SELECT COUNT(DISTINCT asn) FROM events WHERE %s%s AND ts>=? AND asn<>''"
                         % (H_SQL, SV), (since,))
    s["bans"] = q("SELECT COUNT(*) FROM events WHERE type='ban'%s AND ts>=?" % SV, (since,))
    s["last_60s"] = q("SELECT COUNT(*) FROM events WHERE %s%s AND ts>=?" % (H_SQL, SV), (now - 60,))
    s["rate_5m"] = q("SELECT COUNT(*) FROM events WHERE %s%s AND ts>=?" % (H_SQL, SV), (now - 300,))
    s["last_hit"] = q("SELECT MAX(ts) FROM events WHERE %s%s" % (H_SQL, SV))
    s["first_ts"] = slow("first_ts", 3600, lambda: q("SELECT MIN(ts) FROM events"))
    s["totals"] = slow("totals", 60, lambda: {r["service"]: r["c"] for r in rows(
        "SELECT service, COUNT(*) AS c FROM events WHERE %s GROUP BY service" % H_SQL)})
    s["total_all"] = sum(s["totals"].values()) if svc == "all" else s["totals"].get(svc, 0)
    if svc in ("all", "scan"):
        s["scan_packets"] = q("SELECT COALESCE(SUM(count),0) FROM scan_hours WHERE hour>=?", (since - 3600,))
        s["ports"] = [{"port": r["port"], "count": r["c"]} for r in rows(
            "SELECT port, SUM(count) AS c FROM scan_ports WHERE hour>=? GROUP BY port ORDER BY c DESC LIMIT 8",
            (since - 3600,))]
    # credentials
    s["top_users"] = [dict(r) for r in rows(
        "SELECT user, COUNT(*) AS count FROM events WHERE %s%s AND ts>=? AND user IS NOT NULL"
        " AND service<>'web' GROUP BY user ORDER BY count DESC LIMIT 8" % (CRED_SQL, SV), (since,))]
    pw_rows = rows("SELECT password, COUNT(*) AS c FROM events WHERE %s%s AND ts>=? AND password IS NOT NULL"
                   " AND password<>? GROUP BY password ORDER BY c DESC" % (CRED_SQL, SV), (since, REDACTED))
    s["top_passwords"] = [{"password": r["password"], "count": r["c"]} for r in pw_rows[:8]]
    total_pw = sum(r["c"] for r in pw_rows)
    s["pw_total"] = total_pw
    s["pw_distinct"] = len(pw_rows)
    s["pw_common_pct"] = round(100.0 * sum(r["c"] for r in pw_rows if r["password"] in COMMON_PW) / total_pw, 1) \
        if total_pw and COMMON_PW else None
    lens = [0] * 21
    for r in pw_rows:
        lens[min(20, len(r["password"]))] += r["c"]
    s["pw_lengths"] = lens
    s["top_combos"] = [{"combo": r["combo"], "count": r["c"]} for r in rows(
        "SELECT user || ' : ' || password AS combo, COUNT(*) AS c FROM events WHERE %s%s AND ts>=?"
        " AND password IS NOT NULL AND password<>? GROUP BY combo ORDER BY c DESC LIMIT 8" % (CRED_SQL, SV),
        (since, REDACTED))]
    s["new_passwords"] = slow(("newpw", rng), 60, lambda: [
        {"password": r["password"], "first": r["m"], "count": r["c"]} for r in rows(
            "SELECT password, MIN(ts) AS m, COUNT(*) AS c FROM events WHERE password IS NOT NULL AND password<>?"
            " GROUP BY password HAVING m>=? ORDER BY m DESC LIMIT 8", (REDACTED, since))])
    # geography / sources
    s["countries"] = [dict(r) for r in rows(
        "SELECT country, cc, COUNT(*) AS count FROM events WHERE %s%s AND ts>=? AND country IS NOT NULL"
        " AND country<>'Unknown' GROUP BY country ORDER BY count DESC" % (H_SQL, SV), (since,))]
    top_ips = rows("SELECT ip, COUNT(*) AS count, MAX(cc) AS cc, MAX(asn) AS asn FROM events WHERE %s%s"
                   " AND ts>=? GROUP BY ip ORDER BY count DESC LIMIT 8" % (H_SQL, SV), (since,))
    s["top_ips"] = []
    for r in top_ips:
        x = con.execute("SELECT MIN(ts) AS f, MAX(ts) AS l, COUNT(DISTINCT CAST(ts/86400 AS INTEGER)) AS d,"
                        " GROUP_CONCAT(DISTINCT service) AS sv FROM events WHERE ip=? AND %s" % H_SQL,
                        (r["ip"],)).fetchone()
        s["top_ips"].append({"ip": mask(r["ip"]), "count": r["count"], "cc": r["cc"], "asn": r["asn"],
                             "first": x["f"], "last": x["l"], "days": x["d"], "services": x["sv"]})
    s["sources"] = [[r["lon"], r["lat"], r["c"]] for r in rows(
        "SELECT MAX(lon) AS lon, MAX(lat) AS lat, COUNT(*) AS c FROM events WHERE %s%s AND ts>=?"
        " AND lat IS NOT NULL GROUP BY ip ORDER BY c DESC LIMIT 400" % (H_SQL, SV), (since,))]
    # web
    if svc in ("all", "web"):
        s["web_paths"] = [{"path": r["detail"], "count": r["c"]} for r in rows(
            "SELECT detail, COUNT(*) AS c FROM events WHERE service='web' AND type IN ('attack','failed')"
            " AND ts>=? GROUP BY detail ORDER BY c DESC LIMIT 8", (since,))]
        s["web_tools"] = [{"tool": r["user"], "count": r["c"]} for r in rows(
            "SELECT user, COUNT(*) AS c FROM events WHERE service='web' AND type='attack' AND user IS NOT NULL"
            " AND ts>=? GROUP BY user ORDER BY c DESC LIMIT 8", (since,))]
    # ssh toolkits
    if svc in ("all", "ssh"):
        fam = defaultdict(int)
        for r in rows("SELECT client, COUNT(*) AS c FROM events WHERE service='ssh' AND client IS NOT NULL"
                      " AND client<>'' AND ts>=? GROUP BY client", (since,)):
            fam[client_family(r["client"])] += r["c"]
        s["toolkits"] = [{"family": k, "count": v} for k, v in sorted(fam.items(), key=lambda x: -x[1])[:8]]
        s["hassh"] = [{"hassh": r["hassh"], "count": r["c"], "client": r["cl"]} for r in rows(
            "SELECT hassh, COUNT(*) AS c, MAX(client) AS cl FROM events WHERE service='ssh' AND hassh IS NOT NULL"
            " AND hassh<>'' AND ts>=? GROUP BY hassh ORDER BY c DESC LIMIT 6", (since,))]
        s["commands"] = [{"cmd": defang(r["detail"]), "count": r["c"]} for r in rows(
            "SELECT detail, COUNT(*) AS c FROM events WHERE type='cmd' AND ts>=? GROUP BY detail"
            " ORDER BY c DESC LIMIT 40", (since,))]
        s["recent_commands"] = [{"ts": r["ts"], "ip": mask(r["ip"]), "cc": r["cc"], "asn": r["asn"],
                                 "cmd": defang(r["detail"])}
                                for r in rows("SELECT ts, ip, cc, asn, detail FROM events WHERE type='cmd'"
                                              " ORDER BY ts DESC, id DESC LIMIT 80")]
        urls = OrderedDict()
        for r in rows("SELECT detail, ts FROM events WHERE type='cmd' AND ts>=? ORDER BY ts DESC LIMIT 3000",
                      (since,)):
            for u in URL_RX.findall(r["detail"] or ""):
                u = u.rstrip(".,")
                if u not in urls:
                    urls[u] = {"url": defang(u), "count": 0, "last": r["ts"]}
                urls[u]["count"] += 1
        s["malware_urls"] = list(urls.values())[:10]
    # time series
    series = {}
    for r in rows("SELECT service, CAST((ts-?)/? AS INTEGER) AS b, COUNT(*) AS c FROM events WHERE %s%s"
                  " AND ts>=? GROUP BY service, b" % (H_SQL, SV), (since, bsize, since)):
        arr = series.setdefault(r["service"], [0] * nb)
        if 0 <= r["b"] < nb:
            arr[r["b"]] += r["c"]
    s["series"] = {"start": since, "bucket": bsize, "n": nb, "data": series}
    minute = [0] * 60
    for r in rows("SELECT CAST((ts-?)/60 AS INTEGER) AS b, COUNT(*) AS c FROM events WHERE %s%s AND ts>=?"
                  " GROUP BY b" % (H_SQL, SV), (now - 3600, now - 3600)):
        if 0 <= r["b"] < 60:
            minute[r["b"]] += r["c"]
    s["series_minute"] = minute
    heat = [[0] * 24 for _ in range(7)]
    for r in rows("SELECT CAST(strftime('%%w', ts, 'unixepoch', 'localtime') AS INTEGER) AS w,"
                  " CAST(strftime('%%H', ts, 'unixepoch', 'localtime') AS INTEGER) AS h, COUNT(*) AS c"
                  " FROM events WHERE %s%s AND ts>=? GROUP BY w, h" % (H_SQL, SV), (now - 7 * 86400,)):
        heat[(r["w"] + 6) % 7][r["h"]] = r["c"]
    s["heat"] = heat
    feed_types = "type IN ('failed','probe','attack','login','cmd','ban')" if svc == "all" else \
        "type IN ('failed','probe','attack','scan','login','cmd','ban')"
    s["recent"] = [event_dict(r) for r in rows(
        "SELECT * FROM events WHERE %s%s ORDER BY ts DESC LIMIT 60" % (feed_types, SV))]
    s["records"] = slow(("records", svc), 300, lambda: records(con, SV))
    con.close()
    s["banned_now"] = banned_now() if svc in ("all", "ssh", "mail", "ftp") else []
    if svc != "all":
        s["banned_now"] = [b for b in s["banned_now"] if b["svc"] == svc]
    s["f2b_running"] = _ban_cache.get("running", False)
    s["target"] = target_location()
    s["tz_offset_min"] = int(-(time.altzone if time.localtime().tm_isdst > 0 else time.timezone) / 60)
    s["blocklist_count"] = len(blocklist())
    s["alerts"] = {"telegram": bool(CFG.get("TELEGRAM_BOT_TOKEN")), "abuseipdb": bool(CFG.get("ABUSEIPDB_KEY"))}
    return s


def records(con, SV):
    r = {}
    x = con.execute("SELECT date(ts, 'unixepoch', 'localtime') AS d, COUNT(*) AS c FROM events WHERE %s%s"
                    " GROUP BY d ORDER BY c DESC LIMIT 1" % (H_SQL, SV)).fetchone()
    r["record_day"] = {"day": x["d"], "count": x["c"]} if x else None
    x = con.execute("SELECT ip, COUNT(DISTINCT date(ts, 'unixepoch')) AS d, COUNT(*) AS c, MAX(cc) AS cc"
                    " FROM events WHERE %s%s GROUP BY ip ORDER BY d DESC, c DESC LIMIT 1" % (H_SQL, SV)).fetchone()
    r["persistent_ip"] = {"ip": mask(x["ip"]), "days": x["d"], "count": x["c"], "cc": x["cc"]} if x else None
    x = con.execute("SELECT ip, COUNT(*) AS c, MAX(cc) AS cc FROM events WHERE %s%s GROUP BY ip,"
                    " CAST(ts/3600 AS INTEGER) ORDER BY c DESC LIMIT 1" % (H_SQL, SV)).fetchone()
    r["busiest_hour_ip"] = {"ip": mask(x["ip"]), "count": x["c"], "cc": x["cc"]} if x else None
    x = con.execute("SELECT COUNT(DISTINCT ip) FROM events WHERE %s%s" % (H_SQL, SV)).fetchone()
    r["all_ips"] = x[0]
    x = con.execute("SELECT COUNT(DISTINCT password) FROM events WHERE password IS NOT NULL AND password<>?",
                    (REDACTED,)).fetchone()
    r["all_passwords"] = x[0]
    return r


# ---------------------------------------------------------------- blocklist
_bl = {"ts": 0, "rows": []}


def blocklist():
    if time.time() - _bl["ts"] < 300:
        return _bl["rows"]
    con = db()
    since = time.time() - 7 * 86400
    rows = con.execute(
        "SELECT ip, COUNT(*) AS c, MIN(ts) AS f, MAX(ts) AS l, MAX(cc) AS cc, MAX(asn) AS asn,"
        " GROUP_CONCAT(DISTINCT service) AS sv, SUM(type IN ('login','cmd')) AS sh FROM events"
        " WHERE type IN ('failed','attack','login','cmd') AND ts>=? GROUP BY ip"
        " HAVING c>=3 OR sh>0 ORDER BY c DESC", (since,)).fetchall()
    con.close()
    out = [{"ip": r["ip"], "count": r["c"], "first_seen": int(r["f"]), "last_seen": int(r["l"]),
            "cc": r["cc"], "asn": r["asn"], "services": (r["sv"] or "").split(",")}
           for r in rows if r["ip"] not in WHITELIST]
    _bl.update(ts=time.time(), rows=out)
    return out


# ---------------------------------------------------------------- AbuseIPDB reporter (optional)
def abuse_reporter():
    key = CFG.get("ABUSEIPDB_KEY")
    if not key:
        return
    daily_cap = int(CFG.get("ABUSEIPDB_DAILY_CAP", "900"))
    cats = {"ssh": "18,22", "web": "21", "mail": "18,11", "ftp": "18,5", "scan": "14"}
    while True:
        time.sleep(120)
        try:
            day = time.strftime("%Y-%m-%d")
            sent = int(meta_get("abuse_" + day) or 0)
            if sent >= daily_cap:
                continue
            con = db()
            rows = con.execute(
                "SELECT e.ip, e.service, COUNT(*) AS c, GROUP_CONCAT(DISTINCT e.type) AS t FROM events e"
                " LEFT JOIN abuse_reports a ON a.ip=e.ip WHERE e.ts>=? AND e.type IN"
                " ('failed','attack','login','cmd','scan') AND (a.ts IS NULL OR a.ts<?)"
                " GROUP BY e.ip, e.service ORDER BY (e.service='scan'), c DESC LIMIT 40",
                (time.time() - 900, time.time() - 900)).fetchall()
            done = set()
            for r in rows:
                if sent >= daily_cap or r["ip"] in done or r["ip"] in WHITELIST:
                    continue
                if r["service"] == "scan" and r["c"] < 3:
                    continue
                comment = "%s SSHWATCH: %d %s %s event(s) (%s) in the last 15 min" % (BRAND,
                    r["c"], r["service"], "honeypot" if r["service"] == "ssh" else "", r["t"])
                data = urllib.parse.urlencode({"ip": r["ip"], "categories": cats[r["service"]],
                                               "comment": comment[:1000]}).encode()
                req = urllib.request.Request("https://api.abuseipdb.com/api/v2/report", data=data,
                                             headers={"Key": key, "Accept": "application/json"})
                try:
                    urllib.request.urlopen(req, timeout=10).read()
                except Exception:
                    pass
                con.execute("INSERT OR REPLACE INTO abuse_reports(ip, ts) VALUES(?,?)", (r["ip"], time.time()))
                con.commit()
                done.add(r["ip"])
                sent += 1
            con.close()
            meta_set("abuse_" + day, str(sent))
        except Exception as e:
            print("sshwatch: abuseipdb error %r" % (e,), flush=True)


# ---------------------------------------------------------------- housekeeping
def regeo_missing():
    """GeoIP arrived after events were already stored (slow first download): fill in their location."""
    con = db()
    try:
        ips = [r[0] for r in con.execute("SELECT DISTINCT ip FROM events WHERE lat IS NULL LIMIT 200000")]
        for ip in ips:
            g = GEO.lookup(ip)
            if g["lat"] is None and not g["cc"]:
                continue
            con.execute("UPDATE events SET country=?, cc=?, city=?, lat=?, lon=?, asn=? WHERE ip=? AND lat IS NULL",
                        (g["country"], g["cc"], g["city"], g["lat"], g["lon"], g["asn"], ip))
        con.commit()
        small = con.execute("SELECT COUNT(*) FROM events").fetchone()[0] < 200000
    finally:
        con.close()
    if ips and small:  # recount the country / network lists of the archive
        meta_set("agg_v2", "")
        rebuild_aggregates()
    print("sshwatch: geoip loaded, located %d earlier attacker IPs" % len(ips), flush=True)


def housekeeping():
    last_clean = 0
    while True:
        try:
            if GEO.reload():
                regeo_missing()
        except Exception as e:
            print("sshwatch: geoip reload error %r" % (e,), flush=True)
        if time.time() - last_clean < 3600:
            time.sleep(300)
            continue
        last_clean = time.time()
        try:
            con = db()
            now = time.time()
            # attack history is archived forever (no pruning); only the AbuseIPDB throttle expires
            con.execute("DELETE FROM abuse_reports WHERE ts<?", (now - 86400,))
            con.commit()
            con.close()
        except Exception:
            pass
        time.sleep(300)


def stats_ticker():
    while True:
        time.sleep(10)
        with sub_lock:
            watched = bool(subscribers)
        if not watched:  # nobody has the dashboard open: compute nothing
            continue
        try:
            broadcast({"kind": "stats", "stats": stats("all", "24h")})
        except Exception as e:
            print("sshwatch: stats error %r" % (e,), flush=True)


# ---------------------------------------------------------------- archive API (explorer)
ARCHIVE_SEM = threading.BoundedSemaphore(4)   # heavy queries run at most 4 at a time
_arc_cache = OrderedDict()
_arc_lock = threading.Lock()
ARC_MAX_STEPS = 40_000_000                    # sqlite VM steps before a query is cut off
LIST_SORT = {"count": "count", "ips": "ips", "first": "first", "last": "last", "key": "key"}
IP_SORT = {"count": "total", "last": "last", "first": "first", "days": "days", "key": "ip",
           "ips": "total"}
EV_FIELDS = ("user", "password", "detail", "client", "hassh", "cc", "asn")
EV_TYPES = HOSTILE_TYPES + ("ban", "unban")


def ro_db():
    con = sqlite3.connect("file:%s?mode=ro" % DB_PATH, uri=True, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA temp_store=MEMORY")
    steps = [0]

    def guard():
        steps[0] += 1000
        return 1 if steps[0] > ARC_MAX_STEPS else 0
    con.set_progress_handler(guard, 1000)
    return con


def arc_cached(key, ttl, fn):
    now = time.time()
    with _arc_lock:
        hit = _arc_cache.get(key)
        if hit and now - hit[0] < ttl:
            _arc_cache.move_to_end(key)
            return hit[1]
    if not ARCHIVE_SEM.acquire(timeout=20):
        raise TimeoutError("busy")
    try:
        val = fn()
    finally:
        ARCHIVE_SEM.release()
    with _arc_lock:
        _arc_cache[key] = (time.time(), val)
        while len(_arc_cache) > 400:
            _arc_cache.popitem(last=False)
    return val


def like_arg(q):
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def svc_names(bits):
    return [n for n, b in SVC_BIT.items() if (bits or 0) & b]


def out_key(kind, key):
    return defang(key) if kind in ("cmd", "url") else key


def archive_summary():
    def run():
        con = ro_db()
        try:
            kinds = {r[0]: r[1] for r in con.execute(
                "SELECT kind, COUNT(*) FROM (SELECT DISTINCT kind, key, key2 FROM agg_key) GROUP BY kind")}
            kinds["ip"] = con.execute("SELECT COUNT(*) FROM agg_ip WHERE total > 0").fetchone()[0]
            ev = con.execute("SELECT COUNT(*), MIN(ts) FROM events").fetchone()
            return {"kinds": kinds, "events": ev[0], "since": ev[1], "generated": int(time.time())}
        finally:
            con.close()
    return arc_cached(("summary",), 30, run)


def archive_list(kind, svc, q, sort, desc, page, per, csv_all=False):
    def run():
        con = ro_db()
        try:
            order = "DESC" if desc else "ASC"
            lim, off = (200000, 0) if csv_all else (per, (page - 1) * per)
            if kind == "ip":
                where, args = ["1=1"], []
                if svc != "all":
                    where.append("(svc & ?) != 0")
                    args.append(SVC_BIT[svc])
                else:
                    where.append("total > 0")
                if q:
                    where.append("(ip LIKE ? ESCAPE '\\' OR cc LIKE ? ESCAPE '\\' OR country LIKE ? ESCAPE '\\'"
                                 " OR asn LIKE ? ESCAPE '\\' OR city LIKE ? ESCAPE '\\')")
                    args += [like_arg(q)] * 5
                w = " AND ".join(where)
                total = con.execute("SELECT COUNT(*) FROM agg_ip WHERE " + w, args).fetchone()[0]
                rows = [{
                    "key": r["ip"], "count": r["total"], "first": r["first"], "last": r["last"],
                    "days": r["days"], "cc": r["cc"], "country": r["country"], "city": r["city"],
                    "asn": r["asn"], "svc": svc_names(r["svc"]), "failed": r["n_failed"],
                    "probe": r["n_probe"], "attack": r["n_attack"], "scan": r["n_scan"],
                    "login": r["n_login"], "cmd": r["n_cmd"], "ban": r["n_ban"]}
                    for r in con.execute("SELECT * FROM agg_ip WHERE %s ORDER BY %s %s, ip LIMIT ? OFFSET ?"
                                         % (w, IP_SORT[sort], order), args + [lim, off])]
                return {"total": total, "rows": rows}
            where, args = ["kind=?"], [kind]
            if svc != "all":
                where.append("svc=?")
                args.append(svc)
            if q:
                where.append("(key LIKE ? ESCAPE '\\' OR key2 LIKE ? ESCAPE '\\')")
                args += [like_arg(q)] * 2
            w = " AND ".join(where)
            base = ("SELECT key, key2, SUM(count) AS count, SUM(ips) AS ips, MIN(first) AS first,"
                    " MAX(last) AS last, GROUP_CONCAT(DISTINCT svc) AS svcs FROM agg_key WHERE %s"
                    " GROUP BY key, key2" % w)
            total = con.execute("SELECT COUNT(*) FROM (%s)" % base, args).fetchone()[0]
            rows = [{"key": out_key(kind, r["key"]), "key2": r["key2"], "count": r["count"], "ips": r["ips"],
                     "first": r["first"], "last": r["last"], "svc": (r["svcs"] or "").split(",")}
                    for r in con.execute("%s ORDER BY %s %s, key LIMIT ? OFFSET ?"
                                         % (base, LIST_SORT[sort], order), args + [lim, off])]
            return {"total": total, "rows": rows}
        finally:
            con.close()
    return arc_cached(("list", kind, svc, q, sort, desc, page, per, csv_all), 30 if not csv_all else 120, run)


def archive_ip(ip):
    def run():
        con = ro_db()
        try:
            a = con.execute("SELECT * FROM agg_ip WHERE ip=?", (ip,)).fetchone()
            if not a:
                return None
            c = defaultdict(lambda: defaultdict(lambda: [0, 0.0]))

            def add(kind, key, ts):
                e = c[kind][key]
                e[0] += 1
                e[1] = max(e[1], ts)
            for r in con.execute("SELECT ts, service, type, user, password, detail, client, jail FROM events"
                                 " WHERE ip=? ORDER BY id DESC LIMIT 200000", (ip,)):
                svc, t = r["service"] or "ssh", r["type"]
                if t not in HOSTILE_TYPES:
                    continue
                m = attack_method(svc, t, r["user"], r["detail"], r["jail"])
                if m:
                    add("method", m, r["ts"])
                if t in ("failed", "login") and r["password"] is not None:
                    add("combo", "%s : %s" % (r["user"] or "", r["password"]), r["ts"])
                elif t in ("failed", "login") and r["user"] and svc != "web":
                    add("user", r["user"], r["ts"])
                if svc == "web" and r["detail"]:
                    add("path", r["detail"], r["ts"])
                if t == "cmd" and r["detail"]:
                    add("cmd", defang(r["detail"]), r["ts"])
                if t == "scan" and r["detail"]:
                    add("port", r["detail"].lstrip(":"), r["ts"])
                if r["client"]:
                    add("client", r["client"], r["ts"])
            lists = {k: sorted(({"key": key, "count": v[0], "last": v[1]} for key, v in d.items()),
                               key=lambda x: (-x["count"], x["key"]))[:2000] for k, d in c.items()}
            return {"ip": ip, "first": a["first"], "last": a["last"], "days": a["days"], "total": a["total"],
                    "cc": a["cc"], "country": a["country"], "city": a["city"], "asn": a["asn"],
                    "svc": svc_names(a["svc"]),
                    "counts": {k: a["n_" + k] for k in ("failed", "probe", "attack", "scan", "login", "cmd",
                                                         "ban")},
                    "lists": lists}
        finally:
            con.close()
    return arc_cached(("ip", ip), 30, run)


def refang(v):
    return (v.replace("[.]", ".").replace("hxxps://", "https://").replace("hxxp://", "http://")
             .replace("fxp://", "ftp://"))


def archive_events(ip, svc, etype, exact, q, before, limit):
    def run():
        con = ro_db()
        try:
            where, args = ["1=1"], []
            if ip:
                where.append("ip=?")
                args.append(ip)
            if svc != "all":
                where.append("service=?")
                args.append(svc)
            if etype:
                where.append("type=?")
                args.append(etype)
            for f in EV_FIELDS:
                if f in exact:
                    where.append("%s=?" % f)
                    args.append(refang(exact[f]) if f == "detail" else exact[f])
            if q:
                where.append("(ip LIKE ? ESCAPE '\\' OR user LIKE ? ESCAPE '\\' OR password LIKE ? ESCAPE '\\'"
                             " OR detail LIKE ? ESCAPE '\\' OR client LIKE ? ESCAPE '\\')")
                args += [like_arg(q)] * 5
            if before:
                where.append("id<?")
                args.append(before)
            out, cut = [], False
            try:
                for r in con.execute("SELECT * FROM events WHERE %s ORDER BY id DESC LIMIT ?" % " AND ".join(where),
                                     args + [limit]):
                    d = event_dict(r)
                    d["method"] = attack_method(r["service"] or "ssh", r["type"], r["user"], r["detail"], r["jail"])
                    out.append(d)
            except sqlite3.OperationalError as e:
                if "interrupted" not in str(e):
                    raise
                cut = True
            return {"rows": out, "more": len(out) == limit, "cut": cut,
                    "next": out[-1]["id"] if out else None}
        finally:
            con.close()
    return arc_cached(("ev", ip, svc, etype, tuple(sorted(exact.items())), q, before, limit), 10, run)


def csv_cell(v):
    s = "" if v is None else str(v)
    if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s   # neutralise spreadsheet formula injection from attacker-controlled text
    return '"' + s.replace('"', '""') + '"'


def to_csv(kind, rows):
    if kind == "ip":
        cols = ["key", "count", "days", "first", "last", "cc", "country", "city", "asn", "svc",
                "failed", "probe", "attack", "scan", "login", "cmd", "ban"]
    else:
        cols = ["key", "key2", "count", "ips", "first", "last", "svc"]
    head = {"key": "ip" if kind == "ip" else ("user" if kind == "combo" else kind),
            "key2": "password" if kind == "combo" else "detail"}
    lines = [",".join(csv_cell(head.get(c, c)) for c in cols)]
    for r in rows:
        vals = []
        for c in cols:
            v = r.get(c)
            if c in ("first", "last") and v:
                v = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(v))
            elif isinstance(v, list):
                v = " ".join(v)
            vals.append(csv_cell(v))
        lines.append(",".join(vals))
    return ("﻿" + "\r\n".join(lines) + "\r\n").encode("utf-8")


def int_param(params, name, default, lo, hi):
    try:
        v = int((params.get(name) or [default])[0])
    except (TypeError, ValueError):
        v = default
    return max(lo, min(hi, v))


def str_param(params, name, maxlen=200):
    v = (params.get(name) or [""])[0]
    return v[:maxlen] if v else ""


# ---------------------------------------------------------------- http
sse_per_client = defaultdict(int)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30  # slow/idle clients are dropped (also unsticks SSE writes to dead peers)

    def client_key(self):
        h = self.headers
        ip = (h.get("CF-Connecting-IP") or (h.get("X-Forwarded-For") or "").split(",")[0]).strip()
        return ip[:64] or self.client_address[0]

    def log_message(self, *a):
        pass

    def _headers(self, code, ctype, length=None, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-cache")
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _send(self, code, body, ctype, extra=None):
        self._headers(code, ctype, len(body), extra)
        self.wfile.write(body)

    def do_HEAD(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/explore", "/health"):
            body = {"/": INDEX_HTML, "/explore": EXPLORE_HTML}.get(path, b"ok")
            self._headers(200, "text/plain" if path == "/health" else "text/html; charset=utf-8", len(body))
        else:
            self._headers(404, "text/plain", 0)

    def do_POST(self):
        # Cloudflare's "verify you are human" page re-submits the visit as a POST once the
        # visitor passes. Discard the body and bounce back to the same page as a GET.
        try:
            n = min(int(self.headers.get("Content-Length") or 0), 65536)
            if n > 0:
                self.rfile.read(n)
        except (ValueError, OSError):
            pass
        self._send(303, b"", "text/plain", {"Location": "/"})

    def do_GET(self):
        path, _, qs = self.path.partition("?")
        params = urllib.parse.parse_qs(qs)
        if path == "/":
            self._send(200, INDEX_HTML, "text/html; charset=utf-8")
        elif path == "/explore":
            self._send(200, EXPLORE_HTML, "text/html; charset=utf-8")
        elif path.startswith("/api/archive/"):
            self.archive(path[len("/api/archive/"):], params)
        elif path == "/api/stats":
            svc = (params.get("svc") or ["all"])[0]
            rng = (params.get("range") or ["24h"])[0]
            svc = svc if svc in SERVICES else "all"
            rng = rng if rng in RANGES else "24h"
            self._send(200, json.dumps(stats(svc, rng), ensure_ascii=False).encode(),
                       "application/json; charset=utf-8")
        elif path == "/blocklist.txt":
            rows = blocklist()
            body = ("# %s SSHWATCH blocklist - IPs that attacked this server in the last 7 days\n"
                    "# (>=3 SSH/web/mail/FTP attack events, or any fake-shell login). Generated %s UTC.\n"
                    "# Use at your own risk. %d entries.\n" % (BRAND, time.strftime("%Y-%m-%d %H:%M", time.gmtime()),
                                                              len(rows))
                    + "".join(r["ip"] + "\n" for r in rows)).encode()
            self._send(200, body, "text/plain; charset=utf-8", {"Access-Control-Allow-Origin": "*"})
        elif path == "/api/attackers.json":
            body = json.dumps({"generated": int(time.time()), "window_days": 7, "attackers": blocklist()},
                              ensure_ascii=False).encode()
            self._send(200, body, "application/json; charset=utf-8", {"Access-Control-Allow-Origin": "*"})
        elif path == "/health":
            self._send(200, b"ok", "text/plain")
        elif path == "/events":
            ck = self.client_key()
            with sub_lock:
                full = len(subscribers) >= MAX_SUBSCRIBERS
                mine = sse_per_client[ck] >= MAX_SSE_PER_CLIENT
                if not full and not mine:
                    sse_per_client[ck] += 1
            if full or mine:
                self._send(503 if full else 429, b"too many live streams, retry later", "text/plain",
                           {"Retry-After": "30"})
                return
            q = queue.Queue(maxsize=1000)
            with sub_lock:
                subscribers.add(q)
            try:
                self._headers(200, "text/event-stream",
                              extra={"Connection": "keep-alive", "X-Accel-Buffering": "no"})
                self.wfile.write(("retry: 3000\ndata: %s\n\n" % json.dumps(
                    {"kind": "stats", "stats": stats("all", "24h")}, ensure_ascii=False)).encode())
                self.wfile.flush()
                while True:
                    try:
                        data = q.get(timeout=15)
                        self.wfile.write(data.encode())
                    except queue.Empty:
                        self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
            except Exception:
                pass
            finally:
                with sub_lock:
                    subscribers.discard(q)
                    sse_per_client[ck] -= 1
                    if sse_per_client[ck] <= 0:
                        del sse_per_client[ck]
        else:
            self._send(404, b"not found", "text/plain")


def _archive(self, what, params):
    svc = str_param(params, "svc", 8) or "all"
    svc = svc if svc in SERVICES else "all"
    q = str_param(params, "q", 200).strip()
    try:
        if what == "summary":
            body = archive_summary()
        elif what == "list":
            kind = str_param(params, "kind", 16)
            if kind != "ip" and kind not in AGG_KINDS:
                return self._send(400, b"bad kind", "text/plain")
            sort = str_param(params, "sort", 8) or "count"
            sort = sort if sort in LIST_SORT else "count"
            desc = str_param(params, "dir", 4) != "asc"
            if str_param(params, "format", 4) == "csv":
                data = archive_list(kind, svc, q, sort, desc, 1, 200000, csv_all=True)
                return self._send(200, to_csv(kind, data["rows"]), "text/csv; charset=utf-8", {
                    "Content-Disposition": 'attachment; filename="sshwatch-%s-%s.csv"' % (kind, svc)})
            body = archive_list(kind, svc, q, sort, desc, int_param(params, "page", 1, 1, 100000),
                                int_param(params, "per", 100, 10, 500))
        elif what == "ip":
            ip = norm_ip(str_param(params, "ip", 64)) if str_param(params, "ip", 64) else None
            if not ip:
                return self._send(400, b"bad ip", "text/plain")
            body = archive_ip(ip)
            if body is None:
                return self._send(404, b"no record for this ip", "text/plain")
        elif what == "events":
            ip = None
            if str_param(params, "ip", 64):
                ip = norm_ip(str_param(params, "ip", 64))
                if not ip:
                    return self._send(400, b"bad ip", "text/plain")
            etype = str_param(params, "type", 8)
            etype = etype if etype in EV_TYPES else ""
            exact = {f: (params[f][0] or "")[:2048] for f in EV_FIELDS if f in params}
            body = archive_events(ip, svc, etype, exact, q, int_param(params, "before", 0, 0, 2 ** 62),
                                  int_param(params, "limit", 100, 10, 200))
        else:
            return self._send(404, b"not found", "text/plain")
    except TimeoutError:
        return self._send(503, b"busy, retry", "text/plain", {"Retry-After": "5"})
    self._send(200, json.dumps(body, ensure_ascii=False).encode(), "application/json; charset=utf-8")


Handler.archive = _archive


def main():
    os.umask(0o077)
    init_db()
    regeo_all()
    rebuild_aggregates()
    threading.Thread(target=writer, daemon=True).start()
    backfill(AUTH_LOG, parse_auth_line, "auth_backfill_v2")
    backfill(F2B_LOG, parse_f2b_line, "f2b_backfill")
    backfill(POT_LOG, parse_pot_line, "pot_backfill")
    backfill(MAIL_LOG, parse_mail_line, "mail_backfill")
    for target in (
        lambda: follow(AUTH_LOG, parse_auth_line),
        lambda: follow(F2B_LOG, parse_f2b_line),
        lambda: follow(POT_LOG, parse_pot_line),
        lambda: follow(MAIL_LOG, parse_mail_line),
        lambda: follow(SYSLOG, parse_syslog_line),
        lambda: follow(SCAN_LOG, parse_scan_line),
        follow_web, stats_ticker, housekeeping, abuse_reporter,
    ):
        threading.Thread(target=target, daemon=True).start()
    Server((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
