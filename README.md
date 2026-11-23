# SSHWATCH: realtime attack dashboard + SSH honeypot

**Live demo:** https://ssh.anonyviet.com · Built & operated by **AnonyViet**

SSHWATCH turns any Debian/Ubuntu VPS into a public, realtime view of the attacks hitting it:

- **SSH honeypot** on port 22 / 2222 that records every username + password bots try. Notoriously weak
  passwords (`root/123456`, `admin/admin`, …) are "accepted" into a **fake shell that executes nothing**:
  every command the bot types is recorded and answered with canned output.
- **Web attacks** from your access logs: `.env`/`.git` leaks, PHPUnit RCE, path traversal, SQLi, webshell
  hunting, WordPress login and XML-RPC brute force, scanner tools (zgrab, nuclei, sqlmap…).
- **Mail / FTP brute force** (Postfix SASL, Dovecot, Pure-FTPd) and **port scans** (log-only nftables rule).
- **Live dashboard:** world map with attack arcs, live tail, top passwords/combos, bot toolkits (HASSH),
  timeline, heatmap, fail2ban bans.
- **Explorer:** a permanent archive. Lists *every* attacker IP, user:password combo, password, attack
  technique, web path, shell command, port, scanner and SSH client, with search, sorting, CSV export
  and a full dossier per IP.
- Public **blocklist** (`/blocklist.txt`, `/api/attackers.json`), optional **Telegram** alerts and
  **AbuseIPDB** auto-reporting.

## Install (one file)

```bash
curl -fsSL https://raw.githubusercontent.com/anonyvietofficial/sshwatch/main/installer/dist/sshwatch-setup.sh | sudo bash -s -- --brand "YourName"
```

Supported: Ubuntu 20.04 / 22.04 / 24.04 / 26.04 and Debian 11 / 12 / 13 (x86_64 and ARM64, systemd required).

The installer moves your **real** SSH server to port 52022 in two safe steps:

1. It adds port 52022 while 22 stays open.
2. It asks you to log in on the new port from a **new** terminal. Port 22 is handed to the honeypot only
   after you confirm that login worked. If the switch fails half-way, the sshd config is restored automatically.

Full guide (Vietnamese) and all options: [installer/README.md](installer/README.md). `sudo bash sshwatch-setup.sh --help`

Then put a reverse proxy (nginx / Caddy / OpenLiteSpeed: examples in `/opt/sshwatch/examples/`) in front
of `127.0.0.1:8787`.

## Safety and privacy

- The fake shell is pure string handling: no process is ever spawned and nothing touches the filesystem
  or the network. SFTP/SCP, port forwarding, agent and X11 forwarding are refused.
- The honeypot runs as an unprivileged user. The dashboard runs with no Linux capabilities, a read-only
  filesystem and a seccomp filter.
- Captured passwords that match a real account on the server (checked against `/etc/shadow`) are never
  published. Real mailbox / FTP account names are masked. Your own IPs (`--admin-ip`) are never recorded.
- Malware URLs typed by bots are defanged (`hxxp://evil[.]com`) and never fetched.

## Layout

| Path | What |
|---|---|
| `server/app.py` | dashboard backend: log followers, SQLite archive, JSON/SSE API (Python stdlib) |
| `server/index.html`, `server/explore.html` | live dashboard and archive explorer |
| `server/sshpot/pot.py` | the honeypot (asyncssh) |
| `installer/` | `install.sh`, templates, `build.sh` → `dist/sshwatch-setup.sh`, test scripts |

## License

[MIT](LICENSE) © 2026 AnonyViet. Bundled third-party data keeps its own license (see Credits).

## Credits

IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0). Common-password list from
[SecLists](https://github.com/danielmiessler/SecLists) (MIT). Charts by [Apache ECharts](https://echarts.apache.org).
