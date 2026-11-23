#!/usr/bin/env bash
# SSHWATCH installer -- live attack dashboard + SSH honeypot for one Debian/Ubuntu server.
#
#   sudo ./install.sh                      interactive install / upgrade (safe SSH port move)
#   sudo ./install.sh --yes ...            non-interactive (never takes port 22 unless --take-port-22)
#   sudo ./install.sh --finish-ssh-move    after you tested the new SSH port: hand port 22 to the honeypot
#   sudo ./install.sh --status             health report
#   sudo ./install.sh --uninstall [--purge]
#
# Run with --help for every option. Re-running is safe: it upgrades code, keeps the database
# and your settings in /etc/sshwatch/sshwatch.env.
set -Eeuo pipefail
export PYTHONWARNINGS=ignore
umask 022

SW_VERSION="4.0"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FILES="$HERE/files"

APP_DIR=/opt/sshwatch
POT_DIR=/opt/sshpot
ETC=/etc/sshwatch
ENV_FILE=$ETC/sshwatch.env
POT_ENV=$ETC/sshpot.env
SSHD_DROPIN=/etc/ssh/sshd_config.d/05-sshwatch-port.conf
LEGACY_DROPIN=/etc/ssh/sshd_config.d/05-ports.conf
STATE=$ETC/install.state

# ------------------------------------------------------------------ defaults / options
SSH_PORT=""
HONEYPOT_PORTS="22 2222"
ADMIN_IPS=""
BRAND=""
LISTEN=""
WEB_LOGS=""
ASSUME_YES=0
TAKE_22=0
NO_SCAN=0
F2B_PORT=0
MODE=install
PURGE=0

c_red=$'\e[31m'; c_grn=$'\e[32m'; c_yel=$'\e[33m'; c_cyn=$'\e[36m'; c_b=$'\e[1m'; c_0=$'\e[0m'
[ -t 1 ] || { c_red=; c_grn=; c_yel=; c_cyn=; c_b=; c_0=; }
say()  { printf '%s==>%s %s\n' "$c_cyn" "$c_0" "$*"; }
ok()   { printf '  %s✔%s %s\n' "$c_grn" "$c_0" "$*"; }
warn() { printf '  %s!%s %s\n' "$c_yel" "$c_0" "$*" >&2; }
die()  { printf '%sERROR:%s %s\n' "$c_red" "$c_0" "$*" >&2; exit 1; }
trap 'die "failed at line $LINENO: $BASH_COMMAND"' ERR

usage() {
cat <<EOF
SSHWATCH installer v$SW_VERSION

Usage: sudo $0 [options]

  --ssh-port N          port for the REAL sshd once the honeypot takes 22 (default 52022,
                        or the current port if sshd is already off 22)
  --honeypot-ports "P.." honeypot ports (default "22 2222")
  --admin-ip IP         your own IP: never recorded, never logged as a port scan (repeatable;
                        default: the IP of this SSH session)
  --brand NAME          name shown on the dashboard (default: AnonyViet)
  --listen HOST:PORT    where the dashboard listens (default 127.0.0.1:8787, put a reverse proxy in front)
  --web-logs "GLOB.."   access logs to watch (default: CyberPanel, nginx, apache locations)
  --no-scan             do not log port scans (no nftables rule)
  --fail2ban-port       point fail2ban's [sshd] jail at the new SSH port (otherwise only a warning)
  --yes                 no questions; port 22 is only handed to the honeypot with --take-port-22
  --take-port-22        with --yes: move sshd off 22 without waiting for your login test (RISKY)
  --finish-ssh-move     second step of the SSH port move (after you logged in on the new port)
  --status              print a health report and exit
  --uninstall [--purge] remove services (--purge also deletes the database and logs)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --ssh-port) SSH_PORT="${2:?}"; shift ;;
    --honeypot-ports) HONEYPOT_PORTS="${2:?}"; shift ;;
    --admin-ip) ADMIN_IPS="$ADMIN_IPS ${2:?}"; shift ;;
    --brand) BRAND="${2:?}"; shift ;;
    --listen) LISTEN="${2:?}"; shift ;;
    --web-logs) WEB_LOGS="${2:?}"; shift ;;
    --no-scan) NO_SCAN=1 ;;
    --fail2ban-port) F2B_PORT=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    --take-port-22) TAKE_22=1 ;;
    --finish-ssh-move) MODE=finish ;;
    --status) MODE=status ;;
    --uninstall) MODE=uninstall ;;
    --purge) PURGE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done

[ "$(id -u)" = 0 ] || die "run as root (sudo $0)"
command -v systemctl >/dev/null && [ -d /run/systemd/system ] || die "systemd is required"

# ------------------------------------------------------------------ helpers
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
valid_ip() { python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$1" 2>/dev/null; }
env_get() { [ -f "$ENV_FILE" ] && sed -n "s/^$1=//p" "$ENV_FILE" | tail -1 | sed 's/^"\(.*\)"$/\1/' || true; }
env_set() {  # env_set KEY VALUE  (replace or append, value quoted)
  local k="$1" v="$2" tmp
  tmp="$(mktemp)"
  if [ -f "$ENV_FILE" ] && grep -q "^$k=" "$ENV_FILE"; then
    awk -v k="$k" -v v="$v" 'BEGIN{FS=OFS="="} $1==k{print k "=\"" v "\""; next} {print}' "$ENV_FILE" > "$tmp"
  else
    { [ -f "$ENV_FILE" ] && cat "$ENV_FILE"; printf '%s="%s"\n' "$k" "$v"; } > "$tmp"
  fi
  install -m 600 -o root -g root "$tmp" "$ENV_FILE"; rm -f "$tmp"
}
ask_yes() {  # ask_yes "question" -> 0 if the user typed yes
  [ "$ASSUME_YES" = 1 ] && return 1
  local a; printf '%s%s%s [type yes]: ' "$c_b" "$1" "$c_0"; read -r a </dev/tty || return 1
  [ "$a" = yes ] || [ "$a" = YES ]
}
# socket-activated sshd (Ubuntu >= 22.10) only creates /run/sshd on the first connection,
# and both `sshd -t` and `sshd -T` refuse to run without it
sshd_t()   { install -d -m 755 /run/sshd 2>/dev/null || true; /usr/sbin/sshd -t; }
sshd_cfg() { install -d -m 755 /run/sshd 2>/dev/null || true; /usr/sbin/sshd -T 2>/dev/null || true; }
sshd_ports() { sshd_cfg | awk '$1=="port"{print $2}' | sort -un | tr '\n' ' '; }
listening() { ss -Hltn "sport = :$1" 2>/dev/null | grep -q .; }
ssh_unit_restart() {
  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl daemon-reload; systemctl restart ssh.socket
  elif systemctl list-unit-files ssh.service >/dev/null 2>&1 && systemctl cat ssh.service >/dev/null 2>&1; then
    systemctl restart ssh.service
  else
    systemctl restart sshd.service
  fi
}
public_ips() {
  local found
  found="$(ip -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}' | python3 -c '
import ipaddress, sys
for line in sys.stdin:
    try:
        a = ipaddress.ip_address(line.strip())
    except ValueError:
        continue
    if a.is_global:
        print(a)' || true)"
  echo "$found"
  # NAT'ed clouds (AWS, GCP, Oracle...): the public IPv4 is not on any interface
  if ! echo "$found" | grep -q '\.'; then curl -4fsS --max-time 4 https://api.ipify.org 2>/dev/null || true; echo; fi
}
fw_open() {  # fw_open PORT -> open TCP port in ufw / firewalld if one of them is active
  local p="$1"
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw status 2>/dev/null | grep -Eq "^$p(/tcp)?\s+ALLOW" && return 0
    ufw allow "$p/tcp" >/dev/null && ok "ufw: allowed $p/tcp"
  elif systemctl is-active --quiet firewalld 2>/dev/null; then
    # already open (as a port, or 22 via the ssh service)? then leave firewalld alone: a reload
    # would wipe runtime-only rules other tools may have added
    firewall-cmd -q --query-port="$p/tcp" 2>/dev/null && return 0
    [ "$p" = 22 ] && firewall-cmd -q --query-service=ssh 2>/dev/null && return 0
    firewall-cmd -q --add-port="$p/tcp" && firewall-cmd -q --permanent --add-port="$p/tcp" && ok "firewalld: opened $p/tcp"
  fi
}
public_ip_guess() { { public_ips | grep -v ':' | grep . || true; } | head -1; }

# ------------------------------------------------------------------ status / uninstall
do_status() {
  say "SSHWATCH status"
  for u in sshwatch sshpot sshwatch-nft.timer; do
    printf '  %-20s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null || true)"
  done
  echo "  real sshd ports:     $(sshd_ports)"
  echo "  honeypot ports:      $(sed -n 's/^SSHPOT_PORTS=//p' "$POT_ENV" 2>/dev/null | tr -d '"')"
  local l; l="$(env_get LISTEN)"; l="${l:-127.0.0.1:8787}"
  echo "  dashboard:           http://$l  ($(curl -fsS --max-time 5 "http://$l/health" 2>/dev/null || echo DOWN))"
  echo "  events archived:     $(python3 -c "import sqlite3;print(sqlite3.connect('file:$APP_DIR/sshwatch.db?mode=ro',uri=True).execute('select count(*) from events').fetchone()[0])" 2>/dev/null || echo -)"
  echo "  geoip release:       $(cat "$APP_DIR/data/.geoip-release" 2>/dev/null || echo none)"
}

do_uninstall() {
  say "Uninstalling SSHWATCH"
  systemctl disable --now sshpot.service sshwatch.service sshwatch-nft.timer sshwatch-nft.service 2>/dev/null || true
  nft delete table inet sshwatch 2>/dev/null || true
  rm -f /etc/systemd/system/{sshpot.service,sshwatch.service,sshwatch-nft.service,sshwatch-nft.timer}
  rm -rf /etc/systemd/system/sshwatch.service.d
  rm -f /etc/rsyslog.d/10-sshwatch-scan.conf /etc/logrotate.d/sshwatch-scan /etc/logrotate.d/sshpot \
        /etc/cron.weekly/sshwatch-geoip /etc/cron.monthly/sshwatch-geoip /usr/local/sbin/sshwatch-nft-update
  systemctl daemon-reload
  systemctl restart rsyslog 2>/dev/null || true
  ok "services removed"
  if [ -f "$SSHD_DROPIN" ] || [ -f "$LEGACY_DROPIN" ]; then
    local cur; cur="$(sshd_ports)"
    warn "sshd currently listens on: $cur  (honeypot stopped, port 22 is free again)"
    if [ "$ASSUME_YES" = 1 ] || ask_yes "Move the real sshd back to port 22 (keeps $cur open too until you remove it)?"; then
      fw_open 22
      printf '# sshwatch uninstalled: keep the old port and 22 until you decide\n' > "$SSHD_DROPIN.tmp"
      for p in $cur 22; do echo "Port $p"; done | sort -u >> "$SSHD_DROPIN.tmp"
      rm -f "$LEGACY_DROPIN"; mv "$SSHD_DROPIN.tmp" "$SSHD_DROPIN"
      if sshd_t; then ssh_unit_restart; ok "sshd now listens on: $(sshd_ports)"; else die "sshd -t failed, check $SSHD_DROPIN"; fi
      warn "when you no longer need it, delete $SSHD_DROPIN to return to the distro default"
    fi
  fi
  if [ "$PURGE" = 1 ]; then
    rm -rf "$APP_DIR" "$POT_DIR" "$ETC" /var/log/sshpot /var/lib/sshpot /var/log/sshwatch-scan.log*
    userdel sshpot 2>/dev/null || true
    ok "database, logs, keys and settings deleted"
  else
    ok "kept $APP_DIR (database) and $ETC (settings); use --purge to delete them"
  fi
}

# ------------------------------------------------------------------ SSH port move
# Phase 1 (always safe): sshd listens on 22 AND the new port; firewall opened for the new port.
# Phase 2 (only after the admin proved a login on the new port works): sshd leaves 22.
sshd_includes_dropins() { grep -Eq '^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; }

ssh_phase1() {
  local port="$1"
  sshd_includes_dropins || die "/etc/ssh/sshd_config does not Include sshd_config.d/*.conf; add the line 'Port $port' yourself, then rerun"
  local cur; cur="$(sshd_ports)"
  { echo "# managed by sshwatch: real SSH ports (the honeypot gets 22 after --finish-ssh-move)"
    for p in $cur $port; do echo "Port $p"; done | sort -u; } > "$SSHD_DROPIN.tmp"
  mv "$SSHD_DROPIN.tmp" "$SSHD_DROPIN"; chmod 644 "$SSHD_DROPIN"
  sshd_t || { rm -f "$SSHD_DROPIN"; die "sshd -t rejected the new port; nothing changed"; }
  fw_open "$port"
  ssh_unit_restart
  sleep 1
  listening "$port" || die "sshd is not listening on $port (still on: $(sshd_ports)); nothing else changed"
  ok "real sshd now listens on: $(sshd_ports)"
}

SSH_BAK=""
ssh_backup() {
  SSH_BAK="$(mktemp -d /root/.sshwatch-sshd-bak.XXXXXX)"
  cp -a /etc/ssh/sshd_config "$SSH_BAK/"
  [ -f "$SSHD_DROPIN" ] && cp -a "$SSHD_DROPIN" "$SSH_BAK/" || true
  [ -f "$LEGACY_DROPIN" ] && cp -a "$LEGACY_DROPIN" "$SSH_BAK/" || true
}
ssh_restore() {  # put the sshd config back exactly as it was and re-apply it
  [ -n "$SSH_BAK" ] || return 0
  cp -a "$SSH_BAK/sshd_config" /etc/ssh/sshd_config
  rm -f "$SSHD_DROPIN" "$LEGACY_DROPIN"
  [ -f "$SSH_BAK/$(basename "$SSHD_DROPIN")" ] && cp -a "$SSH_BAK/$(basename "$SSHD_DROPIN")" "$SSHD_DROPIN" || true
  [ -f "$SSH_BAK/$(basename "$LEGACY_DROPIN")" ] && cp -a "$SSH_BAK/$(basename "$LEGACY_DROPIN")" "$LEGACY_DROPIN" || true
  ssh_unit_restart || true
  warn "sshd configuration restored; it listens on: $(sshd_ports)"
}
ssh_fail() { ssh_restore; die "$1"; }
sshd_holds_22() { ss -Hltnp 'sport = :22' 2>/dev/null | grep -Eq '"(sshd|systemd)"'; }

ssh_phase2() {
  local port="$1"
  listening "$port" || die "sshd is not listening on $port; run the install first"
  ssh_backup
  # Port lines in the main config would keep 22 open (Port is cumulative): comment them out.
  if grep -Eq '^\s*Port\s+' /etc/ssh/sshd_config; then
    cp -a /etc/ssh/sshd_config "/etc/ssh/sshd_config.sshwatch-bak.$(date +%s)"
    sed -i -E 's/^(\s*Port\s+.*)$/# \1  # disabled by sshwatch (see sshd_config.d)/' /etc/ssh/sshd_config
  fi
  if sshd_cfg | awk '$1=="listenaddress"' | grep -q ':22$'; then
    ssh_fail "a ListenAddress ...:22 line pins sshd to 22; remove it, then rerun --finish-ssh-move"
  fi
  printf '# managed by sshwatch: real SSH lives here, port 22 is the honeypot\nPort %s\n' "$port" > "$SSHD_DROPIN"
  chmod 644 "$SSHD_DROPIN"
  rm -f "$LEGACY_DROPIN"
  sshd_t || ssh_fail "sshd -t failed after removing port 22"
  ssh_unit_restart
  sleep 1
  listening "$port" || ssh_fail "sshd stopped listening on $port"
  sshd_holds_22 && ssh_fail "sshd still holds port 22 after the change: $(ss -Hltnp 'sport = :22')"
  ok "real sshd moved to $port only; port 22 is free for the honeypot"
}

finish_move() {
  local port; port="$(env_get SSH_PORT)"; port="${port:-${SSH_PORT:-52022}}"
  say "Handing port 22 to the honeypot (real SSH stays on $port)"
  ssh_phase2 "$port"
  local hp; hp="$(env_get HONEYPOT_PORTS_WANTED)"; hp="${hp:-22 2222}"
  set_pot_ports "$hp"
  systemctl restart sshpot
  sleep 2
  systemctl is-active --quiet sshpot && ok "honeypot listening on: $hp" || die "sshpot failed: journalctl -u sshpot"
  /usr/local/sbin/sshwatch-nft-update >/dev/null 2>&1 || true
  f2b_note "$port"
}

f2b_note() {
  local port="$1"
  [ -d /etc/fail2ban ] || return 0
  if [ "$F2B_PORT" = 1 ]; then
    printf '[sshd]\nport = %s\n' "$port" > /etc/fail2ban/jail.d/sshwatch-sshd-port.local
    systemctl reload fail2ban 2>/dev/null || systemctl restart fail2ban 2>/dev/null || true
    ok "fail2ban [sshd] now protects port $port"
  else
    warn "fail2ban is installed: make sure its [sshd] jail uses 'port = $port' (or rerun with --fail2ban-port)"
  fi
}

set_pot_ports() {
  sed -i "s/^SSHPOT_PORTS=.*/SSHPOT_PORTS=\"$1\"/" "$POT_ENV"
  env_set HONEYPOT_PORTS "$1"
}

# ------------------------------------------------------------------ main install
do_install() {
  local pip=""
  [ -d "$FILES" ] || die "payload missing: $FILES"
  . /etc/os-release 2>/dev/null || true
  case "${ID:-} ${ID_LIKE:-}" in *debian*|*ubuntu*) ;; *) die "only Debian / Ubuntu are supported (found ${PRETTY_NAME:-unknown})";; esac
  say "SSHWATCH $SW_VERSION on ${PRETTY_NAME:-?}"

  # ---- packages
  say "Installing packages"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq python3 python3-asyncssh python3-maxminddb nftables rsyslog logrotate curl ca-certificates \
    iproute2 openssh-server >/dev/null
  python3 - <<'PY' || die "python3-asyncssh is too old (need >= 2.5)"
import asyncssh, sys
v = tuple(int(x) for x in asyncssh.__version__.split(".")[:2])
sys.exit(0 if v >= (2, 5) else 1)
PY
  ok "python3 $(python3 -c 'import platform;print(platform.python_version())'), asyncssh $(python3 -c 'import asyncssh;print(asyncssh.__version__)')"
  systemctl enable --now rsyslog >/dev/null 2>&1 || true

  # ---- settings (existing values win, flags override)
  install -d -m 755 "$ETC"
  local first_install=0; [ -f "$ENV_FILE" ] || first_install=1
  [ -f "$ENV_FILE" ] || install -m 600 "$FILES/sshwatch.env.example" "$ENV_FILE"

  local self admin_auto
  self="$( { public_ips | grep . || true; } | sort -u | tr '\n' ' ')"
  admin_auto="$(echo "${SSH_CLIENT:-${SSH_CONNECTION:-}}" | awk '{print $1}')"
  [ -n "$ADMIN_IPS" ] || ADMIN_IPS="$(env_get ADMIN_IPS)"
  [ -n "$ADMIN_IPS" ] || ADMIN_IPS="$admin_auto"
  local a clean=""
  for a in $ADMIN_IPS; do valid_ip "$a" && clean="$clean $a" || warn "ignoring invalid admin IP: $a"; done
  ADMIN_IPS="$(echo $clean)"
  [ -n "$BRAND" ] || BRAND="$(env_get BRAND)"; BRAND="${BRAND:-AnonyViet}"
  [ -n "$LISTEN" ] || LISTEN="$(env_get LISTEN)"; LISTEN="${LISTEN:-127.0.0.1:8787}"
  [ -n "$WEB_LOGS" ] || WEB_LOGS="$(env_get WEB_LOGS)"
  [ -n "$WEB_LOGS" ] || WEB_LOGS="/home/*/logs/*.access_log /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access*log"
  for p in $HONEYPOT_PORTS; do valid_port "$p" || die "bad honeypot port: $p"; done

  local cur_ports; cur_ports="$(sshd_ports)"
  [ -n "$cur_ports" ] || die "cannot read the sshd configuration (sshd -T failed)"
  if [ -z "$SSH_PORT" ]; then SSH_PORT="$(env_get SSH_PORT)"; fi
  if [ -z "$SSH_PORT" ]; then
    SSH_PORT=52022
    for p in $cur_ports; do [ "$p" != 22 ] && SSH_PORT="$p" && break; done
  fi
  valid_port "$SSH_PORT" || die "bad --ssh-port"
  for p in $HONEYPOT_PORTS; do [ "$p" = "$SSH_PORT" ] && die "--ssh-port $SSH_PORT collides with a honeypot port"; done

  env_set BRAND "$BRAND"; env_set LISTEN "$LISTEN"; env_set WEB_LOGS "$WEB_LOGS"
  env_set SELF_IPS "$self"; env_set ADMIN_IPS "$ADMIN_IPS"; env_set SSH_PORT "$SSH_PORT"
  env_set HONEYPOT_PORTS_WANTED "$HONEYPOT_PORTS"
  ok "settings: $ENV_FILE (admin IPs: ${ADMIN_IPS:-none}; this server: $self)"
  [ -n "$ADMIN_IPS" ] || warn "no admin IP: your own visits/scans will be recorded (use --admin-ip)"

  # ---- code
  say "Installing files"
  id sshpot >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /var/lib/sshpot --shell /usr/sbin/nologin sshpot
  install -d -m 755 "$APP_DIR" "$POT_DIR"
  install -d -m 700 "$APP_DIR/data"
  install -m 600 "$FILES/app.py" "$APP_DIR/app.py"
  install -m 644 "$FILES/index.html" "$APP_DIR/index.html"
  install -m 644 "$FILES/explore.html" "$APP_DIR/explore.html"
  install -m 644 "$FILES/common-passwords.txt" "$APP_DIR/data/common-passwords.txt"
  install -m 644 "$FILES/pot.py" "$POT_DIR/pot.py"
  install -d -m 700 -o sshpot -g sshpot /var/lib/sshpot
  install -d -m 2750 -o sshpot -g adm /var/log/sshpot
  touch /var/log/sshpot/attempts.jsonl; chown sshpot:adm /var/log/sshpot/attempts.jsonl; chmod 640 /var/log/sshpot/attempts.jsonl
  install -d -m 755 "$APP_DIR/examples"
  cp -a "$FILES/examples/." "$APP_DIR/examples/"
  install -m 755 "$FILES/sshwatch-geoip" /etc/cron.weekly/sshwatch-geoip
  rm -f /etc/cron.monthly/sshwatch-geoip
  install -m 755 "$FILES/sshwatch-nft-update" /usr/local/sbin/sshwatch-nft-update
  install -m 644 "$FILES/logrotate-sshpot" /etc/logrotate.d/sshpot
  install -m 644 "$FILES/logrotate-scan" /etc/logrotate.d/sshwatch-scan
  ok "code in $APP_DIR and $POT_DIR"

  say "Downloading GeoIP data (DB-IP Lite, CC BY 4.0)"
  if /etc/cron.weekly/sshwatch-geoip; then ok "geoip $(cat "$APP_DIR/data/.geoip-release")"; else warn "GeoIP download failed; the map stays empty until the weekly job succeeds"; fi

  # ---- honeypot ports: 22 only once sshd has left it
  local pot_ports="" p
  for p in $HONEYPOT_PORTS; do
    if [ "$p" = 22 ] && { echo " $(sshd_ports) " | grep -q " 22 " || sshd_holds_22; }; then continue; fi
    if listening "$p" && ! systemctl is-active --quiet sshpot; then warn "port $p is already in use, skipping it"; continue; fi
    pot_ports="$pot_ports $p"
  done
  pot_ports="$(echo $pot_ports)"

  local banner; banner="$(ssh -V 2>&1 | sed -n 's/^\(OpenSSH_[^,]*\).*/\1/p' | head -1)"
  cat > "$POT_ENV" <<EOF
# generated by sshwatch install.sh -- honeypot settings
SSHPOT_PORTS="${pot_ports:-2222}"
SSHPOT_LOG=/var/log/sshpot/attempts.jsonl
SSHPOT_KEYS=/var/lib/sshpot
SSHPOT_IGNORE="127.0.0.1 ::1 $ADMIN_IPS $self"
SSHPOT_VERSION="${banner:-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5}"
PYTHONWARNINGS=ignore
EOF
  chmod 644 "$POT_ENV"
  env_set HONEYPOT_PORTS "${pot_ports:-2222}"
  for p in ${pot_ports:-2222}; do fw_open "$p"; done

  # ---- systemd units
  say "Installing services"
  install -m 644 "$FILES/sshpot.service" /etc/systemd/system/sshpot.service
  install -m 644 "$FILES/sshwatch.service" /etc/systemd/system/sshwatch.service
  install -d -m 755 /etc/systemd/system/sshwatch.service.d
  install -m 644 "$FILES/sshwatch-hardening.conf" /etc/systemd/system/sshwatch.service.d/hardening.conf
  install -m 644 "$FILES/sshwatch-nft.service" /etc/systemd/system/sshwatch-nft.service
  install -m 644 "$FILES/sshwatch-nft.timer" /etc/systemd/system/sshwatch-nft.timer
  systemctl daemon-reload

  if [ "$NO_SCAN" = 1 ]; then
    systemctl disable --now sshwatch-nft.timer sshwatch-nft.service >/dev/null 2>&1 || true
    nft delete table inet sshwatch 2>/dev/null || true
    rm -f /etc/rsyslog.d/10-sshwatch-scan.conf
  else
    install -m 644 "$FILES/rsyslog-scan.conf" /etc/rsyslog.d/10-sshwatch-scan.conf
    systemctl restart rsyslog
    if /usr/local/sbin/sshwatch-nft-update; then
      systemctl enable --now sshwatch-nft.timer >/dev/null 2>&1
      ok "port-scan logging on (log-only nftables rule, refreshed every 5 min)"
    else
      warn "nftables not usable here (container VPS?); port-scan logging disabled"
    fi
  fi

  systemctl enable sshpot sshwatch >/dev/null 2>&1
  systemctl restart sshpot
  systemctl restart sshwatch
  local i; for i in $(seq 1 60); do curl -fsS --max-time 2 "http://$LISTEN/health" >/dev/null 2>&1 && break; sleep 1; done
  systemctl is-active --quiet sshwatch || die "sshwatch failed to start: journalctl -u sshwatch -n 50"
  systemctl is-active --quiet sshpot || die "sshpot failed to start: journalctl -u sshpot -n 50"
  ok "dashboard up on http://$LISTEN  ·  honeypot on ${pot_ports:-2222}"

  # ---- SSH port move (only if the admin wants the honeypot on 22 and sshd still holds it)
  if echo " $HONEYPOT_PORTS " | grep -q " 22 " && { echo " $(sshd_ports) " | grep -q " 22 " || sshd_holds_22; }; then
    say "Moving the real SSH server off port 22 (step 1 of 2: add port $SSH_PORT)"
    ssh_phase1 "$SSH_PORT"
    pip="$(public_ip_guess)"
    cat <<EOF

  ${c_b}${c_yel}Keep THIS session open.${c_0} In a NEW terminal, log in on the new port:

      ${c_b}ssh -p $SSH_PORT ${SUDO_USER:-root}@${pip:-<server-ip>}${c_0}

  If your provider has its own firewall / security group (AWS, GCP, Oracle, Azure,
  Hetzner, Vultr...), allow TCP $SSH_PORT there first.
EOF
    if [ "$ASSUME_YES" = 1 ] && [ "$TAKE_22" = 1 ]; then
      warn "--take-port-22: skipping the login test as requested"
      finish_move
    elif ask_yes "Did the login on port $SSH_PORT work?"; then
      finish_move
    else
      warn "port 22 stays with the real sshd for now (sshd listens on: $(sshd_ports))"
      warn "after a successful login on $SSH_PORT run:  sudo $APP_DIR/install.sh --finish-ssh-move"
    fi
  else
    f2b_note "$SSH_PORT"
  fi

  [ -n "$pip" ] || pip="$(public_ip_guess)"
  # keep a copy of the installer next to the app for --finish-ssh-move / --status / --uninstall
  install -d -m 755 "$APP_DIR/installer"
  cp -a "$HERE/." "$APP_DIR/installer/" 2>/dev/null || true
  ln -sf "$APP_DIR/installer/install.sh" "$APP_DIR/install.sh"
  echo "version=$SW_VERSION installed=$(date -u +%FT%TZ)" > "$STATE"

  cat <<EOF

${c_grn}${c_b}SSHWATCH is running.${c_0}
  dashboard (local):  http://$LISTEN       explorer: http://$LISTEN/explore
  real SSH port:      $(sshd_ports)
  honeypot ports:     $(sed -n 's/^SSHPOT_PORTS=//p' "$POT_ENV" | tr -d '"')
  settings:           $ENV_FILE   (Telegram / AbuseIPDB keys go here, then: systemctl restart sshwatch)
  status / remove:    sudo $APP_DIR/install.sh --status | --uninstall

Publish it with a reverse proxy to http://$LISTEN -- ready-made configs:
  $APP_DIR/examples/nginx.conf   $APP_DIR/examples/Caddyfile   $APP_DIR/examples/openlitespeed.txt
Quick look without a proxy:  ssh -p ${SSH_PORT} -L 8787:$LISTEN root@${pip:-<server-ip>}  then open http://localhost:8787
EOF
  [ "$first_install" = 1 ] || true
}

case "$MODE" in
  status) do_status ;;
  uninstall) do_uninstall ;;
  finish) [ -f "$POT_ENV" ] || die "not installed yet"; finish_move ;;
  install) do_install ;;
esac
