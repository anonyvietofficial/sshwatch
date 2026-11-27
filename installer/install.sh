#!/usr/bin/env bash
# SSHWATCH installer -- live attack dashboard + SSH honeypot for one Debian/Ubuntu server.
#
#   sudo bash install.sh                   interactive install / upgrade (safe SSH port move)
#   sudo bash install.sh --yes ...         non-interactive (never takes port 22 unless --take-port-22)
#   sudo bash install.sh --finish-ssh-move after you tested the new SSH port: hand port 22 to the honeypot
#   sudo bash install.sh --status          health report
#   sudo bash install.sh --uninstall [--purge]
#
# Supported: Ubuntu 20.04 / 22.04 / 24.04 / 26.04, Debian 11 / 12 / 13 (systemd, Python >= 3.8).
# Re-running is safe: it upgrades code, keeps the database and /etc/sshwatch/sshwatch.env.
if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi   # started with `sh`: switch to bash
set -Eeuo pipefail
export PYTHONWARNINGS=ignore LC_ALL=C.UTF-8 PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"
umask 022

SW_VERSION="4.2"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FILES="$HERE/files"

APP_DIR=/opt/sshwatch
POT_DIR=/opt/sshpot
VENV=$APP_DIR/venv
ETC=/etc/sshwatch
ENV_FILE=$ETC/sshwatch.env
POT_ENV=$ETC/sshpot.env
SSHD_DROPIN=/etc/ssh/sshd_config.d/05-sshwatch-port.conf
LEGACY_DROPIN=/etc/ssh/sshd_config.d/05-ports.conf
STATE=$ETC/install.state
UNITS="sshwatch.service sshpot.service sshwatch-nft.service sshwatch-nft.timer sshwatch-geoip.service sshwatch-geoip.timer sshwatch-fw.service sshwatch-fw.timer"

# ------------------------------------------------------------------ options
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
trap 'die "unexpected failure at line $LINENO: $BASH_COMMAND  (please report it with the output above)"' ERR

usage() {
cat <<EOF
SSHWATCH installer v$SW_VERSION   (Ubuntu 20.04+ / Debian 11+)

Usage: sudo bash $0 [options]

  --ssh-port N           port for the REAL sshd once the honeypot takes 22 (default 52022,
                         or the current port if sshd is already off 22)
  --honeypot-ports "P.." honeypot ports (default "22 2222")
  --admin-ip IP          your own IP: never recorded, never logged as a port scan (repeatable;
                         default: the IP of this SSH session)
  --brand NAME           name shown on the dashboard (default: AnonyViet)
  --listen HOST:PORT     where the dashboard listens (default 127.0.0.1:8787; next free port if taken)
  --web-logs "GLOB.."    access logs to watch (default: CyberPanel, nginx, apache locations)
  --no-scan              do not log port scans (no nftables rule)
  --fail2ban-port        point fail2ban's [sshd] jail at the new SSH port (otherwise only a warning)
  --yes                  no questions; port 22 is only handed to the honeypot with --take-port-22
  --take-port-22         with --yes: move sshd off 22 without waiting for your login test (RISKY)
  --finish-ssh-move      second step of the SSH port move (after you logged in on the new port)
  --status               print a health report and exit
  --uninstall [--purge]  remove services (--purge also deletes the database and logs)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --ssh-port) SSH_PORT="${2:?--ssh-port needs a value}"; shift ;;
    --honeypot-ports) HONEYPOT_PORTS="${2:?--honeypot-ports needs a value}"; shift ;;
    --admin-ip) ADMIN_IPS="$ADMIN_IPS ${2:?--admin-ip needs a value}"; shift ;;
    --brand) BRAND="${2:?--brand needs a value}"; shift ;;
    --listen) LISTEN="${2:?--listen needs a value}"; shift ;;
    --web-logs) WEB_LOGS="${2:?--web-logs needs a value}"; shift ;;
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

[ "$(id -u)" = 0 ] || die "run as root: sudo bash $0"
command -v systemctl >/dev/null && [ -d /run/systemd/system ] || \
  die "systemd is not running here (OpenVZ/LXC container or WSL without systemd?). SSHWATCH needs systemd."

# ------------------------------------------------------------------ small helpers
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
  [ -r /dev/tty ] || return 1
  local a; printf '%s%s%s [type yes]: ' "$c_b" "$1" "$c_0" >/dev/tty; read -r a </dev/tty || return 1
  [ "$a" = yes ] || [ "$a" = YES ] || [ "$a" = y ]
}
# socket-activated sshd (Ubuntu >= 22.10) only creates /run/sshd on the first connection,
# and both `sshd -t` and `sshd -T` refuse to run without it
sshd_t()   { install -d -m 755 /run/sshd 2>/dev/null || true; /usr/sbin/sshd -t; }
sshd_cfg() { install -d -m 755 /run/sshd 2>/dev/null || true; /usr/sbin/sshd -T 2>/dev/null || true; }
sshd_ports() { sshd_cfg | awk '$1=="port"{print $2}' | sort -un | tr '\n' ' '; }
listening() { ss -Hltn "sport = :$1" 2>/dev/null | grep -q .; }
listener_of() { ss -Hltnp "sport = :$1" 2>/dev/null | grep -o 'users:(("[^"]*"' | head -1 | sed 's/users:(("//;s/"//'; }
sshd_holds_22() { ss -Hltnp 'sport = :22' 2>/dev/null | grep -Eq '"(sshd|systemd)"'; }
ssh_unit_restart() {
  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl daemon-reload; systemctl restart ssh.socket
  elif systemctl cat ssh.service >/dev/null 2>&1; then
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
public_ip_guess() { { public_ips | grep -v ':' | grep . || true; } | head -1; }

# open a TCP port in whatever host firewall is active (ufw, firewalld, or plain iptables)
fw_open() {
  local p="$1"
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw status 2>/dev/null | grep -Eq "^$p(/tcp)?\s+ALLOW" && return 0
    ufw allow "$p/tcp" >/dev/null && ok "ufw: allowed $p/tcp"
  elif systemctl is-active --quiet firewalld 2>/dev/null; then
    # already open? then leave firewalld alone: a reload would wipe runtime rules of other tools
    firewall-cmd -q --query-port="$p/tcp" 2>/dev/null && return 0
    [ "$p" = 22 ] && firewall-cmd -q --query-service=ssh 2>/dev/null && return 0
    firewall-cmd -q --add-port="$p/tcp" && firewall-cmd -q --permanent --add-port="$p/tcp" && ok "firewalld: opened $p/tcp"
  else
    local t touched=0
    for t in iptables ip6tables; do
      command -v "$t" >/dev/null || continue
      if "$t" -S INPUT 2>/dev/null | grep -Eq '^-P INPUT (DROP|REJECT)|-j (DROP|REJECT)'; then
        "$t" -C INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || { "$t" -I INPUT -p tcp --dport "$p" -j ACCEPT && touched=1; }
      fi
    done
    if [ "$touched" = 1 ]; then
      if command -v netfilter-persistent >/dev/null; then netfilter-persistent save >/dev/null 2>&1 || true; ok "iptables: allowed $p/tcp (saved)"
      else ok "iptables: allowed $p/tcp (kept open across reboots by sshwatch-fw.timer)"; fi
    fi
    if nft list ruleset 2>/dev/null | grep -v sshwatch | grep -Eq 'hook input .*policy drop'; then
      warn "an nftables ruleset drops incoming traffic by default: make sure TCP $p is allowed (e.g. /etc/nftables.conf)"
    fi
  fi
}

# ------------------------------------------------------------------ packages & python runtime
apt_busy() {
  # a lock file is held (fuser comes with psmisc, usually present) ...
  if command -v fuser >/dev/null 2>&1 && \
     fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock >/dev/null 2>&1; then
    return 0
  fi
  # ... or apt/dpkg/unattended-upgrade itself runs. NOT "unattended-upgr" by name: Ubuntu keeps
  # /usr/share/unattended-upgrades/unattended-upgrade-shutdown running forever under that name.
  pgrep -f '(^|/)(apt-get|apt|aptitude|dpkg)( |$)|bin/unattended-upgrade( |$)|apt\.systemd\.daily' >/dev/null 2>&1
}
apt_wait() {
  local i=0
  while apt_busy; do
    [ "$i" = 0 ] && warn "another apt/dpkg process is running (automatic updates on a fresh VPS?), waiting for it..."
    i=$((i + 1)); [ "$i" -gt 120 ] && die "apt is still busy after 10 minutes; run the installer again later"
    sleep 5
  done
}
APT_OPTS=(-y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=600)
apt_install() { apt_wait; apt-get install "${APT_OPTS[@]}" --no-install-recommends "$@" >/dev/null 2>&1; }

install_packages() {
  say "Installing packages"
  export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
  apt_wait
  dpkg --configure -a >/dev/null 2>&1 || true      # finish an install that was interrupted earlier
  apt-get update -q >/dev/null 2>&1 || warn "apt-get update reported errors (a broken third-party repo?); continuing"
  apt_install python3 openssh-server openssh-client iproute2 curl ca-certificates procps gzip \
    || die "could not install the base packages (python3, openssh-server, iproute2, curl). Check 'apt-get install python3' by hand."
  local p
  for p in rsyslog logrotate nftables python3-maxminddb python3-asyncssh python3-venv; do
    dpkg -s "$p" >/dev/null 2>&1 || apt_install "$p" || warn "package $p is not available here; continuing without it"
  done
  # images whose first-boot (cloud-init) never generated SSH host keys: sshd cannot even parse its config
  if ! ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1; then
    ssh-keygen -A >/dev/null 2>&1 && ok "generated missing SSH host keys" || warn "could not generate SSH host keys"
  fi
  systemctl enable --now rsyslog >/dev/null 2>&1 || warn "rsyslog is not running: SSH/mail/FTP log sources will stay empty"
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || \
    die "Python $(python3 -c 'import platform;print(platform.python_version())') is too old; SSHWATCH needs Ubuntu 20.04+ or Debian 11+"
}

py_ok() {  # py_ok PYTHON -> 0 if it can import a recent enough asyncssh and maxminddb
  "$1" - <<'PY' >/dev/null 2>&1
import sys, warnings
warnings.simplefilter("ignore")
import asyncssh, maxminddb
v = tuple(int(x) for x in asyncssh.__version__.split(".")[:2])
sys.exit(0 if v >= (2, 5) else 1)
PY
}

PY=/usr/bin/python3
setup_python() {
  if py_ok /usr/bin/python3; then
    PY=/usr/bin/python3
    ok "python $($PY -c 'import platform;print(platform.python_version())') with distro asyncssh $($PY -W ignore -c 'import asyncssh;print(asyncssh.__version__)')"
    return
  fi
  # distro asyncssh missing or too old (Ubuntu 20.04: 1.18, Debian 11: 2.2): private virtualenv
  say "Distro asyncssh is missing or too old: building a private Python environment in $VENV"
  if ! python3 -c 'import ensurepip, venv' >/dev/null 2>&1; then
    local v; v="$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')"
    apt_install python3-venv || apt_install "python$v-venv" || die "cannot install python3-venv"
  fi
  # isolated venv: the distro's own python3-openssl etc. are too old for a current cryptography and
  # would get imported by asyncssh if system site-packages were visible
  if [ -f "$VENV/pyvenv.cfg" ] && grep -qi 'include-system-site-packages *= *true' "$VENV/pyvenv.cfg"; then
    rm -rf "$VENV"
  fi
  [ -x "$VENV/bin/python" ] || python3 -m venv "$VENV" || die "python3 -m venv failed"
  "$VENV/bin/python" -m pip install -q --disable-pip-version-check --upgrade "pip<25.1" >/dev/null 2>&1 || true
  local pipout
  pipout="$("$VENV/bin/python" -m pip install -q --disable-pip-version-check \
      "asyncssh==2.14.2" "cryptography>=39,<44" "typing_extensions>=4.0" "maxminddb>=2.0,<2.7" 2>&1)" || {
    echo "$pipout" | tail -5 >&2
    die "pip could not install asyncssh/maxminddb (is https://pypi.org reachable from this server?)"
  }
  py_ok "$VENV/bin/python" || {
    "$VENV/bin/python" -W ignore -c 'import asyncssh, maxminddb' 2>&1 | tail -3 >&2
    die "the private Python environment does not work ($VENV)"
  }
  PY="$VENV/bin/python"
  ok "python $($PY -c 'import platform;print(platform.python_version())') with asyncssh $($PY -W ignore -c 'import asyncssh;print(asyncssh.__version__)') (private venv)"
}

# ------------------------------------------------------------------ services
install_unit() {  # install_unit NAME  (templated: @PYTHON@)
  sed "s#@PYTHON@#$PY#g" "$FILES/$1" > "/etc/systemd/system/$1.tmp"
  chmod 644 "/etc/systemd/system/$1.tmp"; mv "/etc/systemd/system/$1.tmp" "/etc/systemd/system/$1"
}

# start a service; if the systemd sandbox is too strict for this kernel/systemd, retry with a relaxed one
start_service() {
  local u="$1" check="${2:-}"
  rm -f "/etc/systemd/system/$u.service.d/zz-compat.conf"
  systemctl daemon-reload
  systemctl enable "$u" >/dev/null 2>&1 || true
  systemctl restart "$u" || true
  if service_healthy "$u" "$check"; then return 0; fi
  warn "$u did not start with the full sandbox; retrying with compatible settings"
  install -d -m 755 "/etc/systemd/system/$u.service.d"
  printf '[Service]\n# added by sshwatch install.sh: this system rejects part of the sandbox\nMemoryDenyWriteExecute=no\nSystemCallFilter=\n' \
    > "/etc/systemd/system/$u.service.d/zz-compat.conf"
  systemctl daemon-reload; systemctl restart "$u" || true
  service_healthy "$u" "$check" && { ok "$u running with compatibility sandbox"; return 0; }
  journalctl -u "$u" -n 25 --no-pager >&2 || true
  die "$u failed to start (log above)"
}
service_healthy() {
  local u="$1" check="$2" i
  for i in $(seq 1 45); do
    sleep 1
    systemctl is-active --quiet "$u" || continue
    if [ -n "$check" ]; then curl -fsS --max-time 2 "$check" >/dev/null 2>&1 && return 0
    elif [ "$i" -ge 3 ]; then return 0; fi
  done
  return 1
}

# ------------------------------------------------------------------ status / uninstall
do_status() {
  say "SSHWATCH status ($(cat "$STATE" 2>/dev/null || echo 'not installed'))"
  local u
  for u in sshwatch sshpot sshwatch-nft.timer sshwatch-geoip.timer; do
    printf '  %-22s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null || true)"
  done
  echo "  real sshd ports:       $(sshd_ports)"
  echo "  honeypot ports:        $(sed -n 's/^SSHPOT_PORTS=//p' "$POT_ENV" 2>/dev/null | tr -d '"')"
  local l; l="$(env_get LISTEN)"; l="${l:-127.0.0.1:8787}"
  echo "  dashboard:             http://$l  ($(curl -fsS --max-time 5 "http://$l/health" 2>/dev/null || echo DOWN))"
  echo "  events archived:       $(python3 -c "import sqlite3;print(sqlite3.connect('file:$APP_DIR/sshwatch.db?mode=ro',uri=True).execute('select count(*) from events').fetchone()[0])" 2>/dev/null || echo -)"
  echo "  geoip release:         $(cat "$APP_DIR/data/.geoip-release" 2>/dev/null || echo none)"
  echo "  python:                $(systemctl show -p ExecStart sshwatch 2>/dev/null | grep -o 'path=[^ ;]*' | head -1 | cut -d= -f2)"
}

do_uninstall() {
  say "Uninstalling SSHWATCH"
  local u
  for u in $UNITS; do systemctl disable --now "$u" >/dev/null 2>&1 || true; done
  nft delete table inet sshwatch 2>/dev/null || true
  for u in $UNITS; do rm -f "/etc/systemd/system/$u"; rm -rf "/etc/systemd/system/$u.d"; done
  rm -f /etc/rsyslog.d/10-sshwatch-scan.conf /etc/logrotate.d/sshwatch-scan /etc/logrotate.d/sshpot \
        /etc/cron.weekly/sshwatch-geoip /etc/cron.monthly/sshwatch-geoip \
        /usr/local/sbin/sshwatch-nft-update /usr/local/sbin/sshwatch-geoip /usr/local/sbin/sshwatch-fw
  systemctl daemon-reload
  systemctl restart rsyslog 2>/dev/null || true
  local t hpp; hpp="$(sed -n 's/^SSHPOT_PORTS=//p' "$POT_ENV" 2>/dev/null | tr -d '"')"
  for t in iptables ip6tables; do   # drop the openings made for the honeypot ports (the SSH one stays)
    command -v "$t" >/dev/null || continue
    for p in $hpp; do [ "$p" = 22 ] && continue; while "$t" -D INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null; do :; done; done
  done
  ok "services removed"
  if [ -f "$SSHD_DROPIN" ] || [ -f "$LEGACY_DROPIN" ]; then
    local cur; cur="$(sshd_ports)"
    warn "sshd currently listens on: $cur  (honeypot stopped, port 22 is free again)"
    if [ "$ASSUME_YES" = 1 ] || ask_yes "Move the real sshd back to port 22 (keeps $cur open too until you remove it)?"; then
      fw_open 22
      { printf '# sshwatch uninstalled: keep the old port and 22 until you decide\n'
        for p in $cur 22; do echo "Port $p"; done | sort -u; } > "$SSHD_DROPIN.tmp"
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
sshd_includes_dropins() { grep -Eqi '^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; }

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

ssh_phase1() {
  local port="$1"
  ssh_backup
  install -d -m 755 /etc/ssh/sshd_config.d
  if ! sshd_includes_dropins; then   # Debian 10/11 images, hand-written configs
    sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
    ok "added 'Include /etc/ssh/sshd_config.d/*.conf' to sshd_config (backup in $SSH_BAK)"
  fi
  local cur; cur="$(sshd_ports)"
  { echo "# managed by sshwatch: real SSH ports (the honeypot gets 22 after --finish-ssh-move)"
    for p in $cur $port; do echo "Port $p"; done | sort -u; } > "$SSHD_DROPIN"
  chmod 644 "$SSHD_DROPIN"
  sshd_t || ssh_fail "sshd -t rejected the new port; nothing changed"
  fw_open "$port"
  ssh_unit_restart
  sleep 1
  listening "$port" || ssh_fail "sshd did not start listening on $port"
  ok "real sshd now listens on: $(sshd_ports)"
}

ssh_phase2() {
  local port="$1"
  listening "$port" || die "sshd is not listening on $port; run the install first"
  ssh_backup
  # Port lines in the main config would keep 22 open (Port is cumulative): comment them out.
  if grep -Eq '^\s*Port\s+' /etc/ssh/sshd_config; then
    sed -i -E 's/^(\s*Port\s+.*)$/# \1  # disabled by sshwatch (see sshd_config.d)/' /etc/ssh/sshd_config
  fi
  printf '# managed by sshwatch: real SSH lives here, port 22 is the honeypot\nPort %s\n' "$port" > "$SSHD_DROPIN"
  chmod 644 "$SSHD_DROPIN"
  rm -f "$LEGACY_DROPIN"
  sshd_t || ssh_fail "sshd -t failed after removing port 22"
  # checked only now: older OpenSSH (8.x) prints a derived "listenaddress 0.0.0.0:22" for every Port line,
  # so with Port 22 gone, a remaining :22 means an explicit "ListenAddress x:22" pins sshd to 22
  if sshd_cfg | awk '$1=="listenaddress"' | grep -q ':22$'; then
    ssh_fail "a 'ListenAddress ...:22' line in the sshd config pins sshd to port 22; remove it, then rerun --finish-ssh-move"
  fi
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
  local p; for p in $hp; do fw_open "$p"; done
  start_service sshpot
  ok "honeypot listening on: $hp"
  /usr/local/sbin/sshwatch-nft-update >/dev/null 2>&1 || true
  f2b_note "$port"
}

f2b_note() {
  local port="$1"
  [ -d /etc/fail2ban ] || return 0
  if [ "$F2B_PORT" = 1 ]; then
    install -d -m 755 /etc/fail2ban/jail.d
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

pick_listen() {  # keep the configured address, or find a free local port starting at 8787
  local want="$1" host port
  host="${want%:*}"; port="${want##*:}"
  valid_port "$port" || die "bad --listen value: $want"
  if listening "$port" && ! listener_of "$port" | grep -q "^python" && ! systemctl is-active --quiet sshwatch; then
    local p
    for p in $(seq $((port + 1)) $((port + 30))); do
      listening "$p" || { warn "port $port is used by $(listener_of "$port"); the dashboard uses $p instead"; echo "$host:$p"; return; }
    done
    die "no free port near $port for the dashboard (use --listen)"
  fi
  echo "$want"
}

# ------------------------------------------------------------------ main install
do_install() {
  local pip=""
  [ -d "$FILES" ] || die "payload missing: $FILES"
  . /etc/os-release 2>/dev/null || true
  case "${ID:-} ${ID_LIKE:-}" in *debian*|*ubuntu*) ;; *) die "only Debian / Ubuntu are supported (found ${PRETTY_NAME:-unknown})";; esac
  say "SSHWATCH $SW_VERSION on ${PRETTY_NAME:-?} ($(uname -m))"
  local free; free="$(df -Pm /opt 2>/dev/null | awk 'NR==2{print $4}')"
  [ -z "$free" ] || [ "$free" -ge 400 ] || die "only ${free} MB free on /opt; SSHWATCH needs about 400 MB (GeoIP data + packages)"

  install_packages
  setup_python

  # ---- settings (existing values win, flags override)
  install -d -m 755 "$ETC"
  [ -f "$ENV_FILE" ] || install -m 600 "$FILES/sshwatch.env.example" "$ENV_FILE"

  local self admin_auto
  self="$( { public_ips | grep . || true; } | sort -u | tr '\n' ' ')"
  admin_auto="$(echo "${SSH_CLIENT:-${SSH_CONNECTION:-}}" | awk '{print $1}')"
  [ -n "$ADMIN_IPS" ] || ADMIN_IPS="$(env_get ADMIN_IPS)"
  [ -n "$ADMIN_IPS" ] || ADMIN_IPS="$admin_auto"
  local a clean=""
  for a in $ADMIN_IPS; do if valid_ip "$a"; then clean="$clean $a"; else warn "ignoring invalid admin IP: $a"; fi; done
  ADMIN_IPS="$(echo $clean)"
  [ -n "$BRAND" ] || BRAND="$(env_get BRAND)"; BRAND="${BRAND:-AnonyViet}"
  BRAND="$(printf '%s' "$BRAND" | tr -d '"\\$`\n' | cut -c1-40)"
  [ -n "$LISTEN" ] || LISTEN="$(env_get LISTEN)"; LISTEN="$(pick_listen "${LISTEN:-127.0.0.1:8787}")"
  [ -n "$WEB_LOGS" ] || WEB_LOGS="$(env_get WEB_LOGS)"
  [ -n "$WEB_LOGS" ] || WEB_LOGS="/home/*/logs/*.access_log /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access*log"
  local p
  for p in $HONEYPOT_PORTS; do valid_port "$p" || die "bad honeypot port: $p"; done

  local cur_ports; cur_ports="$(sshd_ports)"
  [ -n "$cur_ports" ] || die "cannot read the sshd configuration ('sshd -T' failed); fix /etc/ssh/sshd_config first"
  [ -n "$SSH_PORT" ] || SSH_PORT="$(env_get SSH_PORT)"
  if [ -z "$SSH_PORT" ]; then
    SSH_PORT=52022
    for p in $cur_ports; do if [ "$p" != 22 ]; then SSH_PORT="$p"; break; fi; done
  fi
  valid_port "$SSH_PORT" || die "bad --ssh-port: $SSH_PORT"
  [ "$SSH_PORT" != 22 ] || die "--ssh-port cannot be 22 (that is where the honeypot goes)"
  local hp=""
  for p in $HONEYPOT_PORTS; do
    if [ "$p" = "$SSH_PORT" ]; then warn "honeypot port $p is your real SSH port; leaving it out"; else hp="$hp $p"; fi
  done
  HONEYPOT_PORTS="$(echo $hp)"
  [ -n "$HONEYPOT_PORTS" ] || die "no honeypot port left (see --honeypot-ports)"

  env_set BRAND "$BRAND"; env_set LISTEN "$LISTEN"; env_set WEB_LOGS "$WEB_LOGS"
  env_set SELF_IPS "$self"; env_set ADMIN_IPS "$ADMIN_IPS"; env_set SSH_PORT "$SSH_PORT"
  env_set HONEYPOT_PORTS_WANTED "$HONEYPOT_PORTS"
  ok "settings: $ENV_FILE (admin IPs: ${ADMIN_IPS:-none}; this server: ${self:-unknown})"
  [ -n "$ADMIN_IPS" ] || warn "no admin IP: your own visits/scans will be recorded (use --admin-ip)"

  # ---- code
  say "Installing files"
  id sshpot >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /var/lib/sshpot --shell /usr/sbin/nologin sshpot
  getent group adm >/dev/null || groupadd --system adm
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
  install -m 755 "$FILES/sshwatch-geoip" /usr/local/sbin/sshwatch-geoip
  rm -f /etc/cron.weekly/sshwatch-geoip /etc/cron.monthly/sshwatch-geoip   # replaced by a systemd timer
  install -m 755 "$FILES/sshwatch-nft-update" /usr/local/sbin/sshwatch-nft-update
  install -m 755 "$FILES/sshwatch-fw" /usr/local/sbin/sshwatch-fw
  install -m 644 "$FILES/logrotate-sshpot" /etc/logrotate.d/sshpot
  install -m 644 "$FILES/logrotate-scan" /etc/logrotate.d/sshwatch-scan
  ok "code in $APP_DIR and $POT_DIR"

  say "Downloading GeoIP data (DB-IP Lite, CC BY 4.0)"
  local geo_bg=0
  if timeout 150 /usr/local/sbin/sshwatch-geoip; then ok "geoip $(cat "$APP_DIR/data/.geoip-release" 2>/dev/null)"
  else
    geo_bg=1; rm -f "$APP_DIR"/data/*.tmp "$APP_DIR"/data/*.new
    warn "the GeoIP server is slow right now: the download continues in the background and the map fills in by itself"
  fi

  # ---- honeypot ports: 22 only once sshd has left it
  local pot_ports=""
  for p in $HONEYPOT_PORTS; do
    if [ "$p" = 22 ] && { echo " $(sshd_ports) " | grep -q " 22 " || sshd_holds_22; }; then continue; fi
    if listening "$p" && [ "$(listener_of "$p")" != python3 ] && [ "$(listener_of "$p")" != python ]; then
      warn "port $p is already used by $(listener_of "$p"), the honeypot skips it"; continue
    fi
    pot_ports="$pot_ports $p"
  done
  pot_ports="$(echo $pot_ports)"
  if [ -z "$pot_ports" ]; then
    for p in 2222 2223 22222; do listening "$p" || { pot_ports=$p; break; }; done
    warn "none of the requested honeypot ports is usable right now; using $pot_ports until port 22 is free"
  fi

  local banner; banner="$(ssh -V 2>&1 | sed -n 's/^\(OpenSSH_[^,]*\).*/\1/p' | head -1)"
  cat > "$POT_ENV" <<EOF
# generated by sshwatch install.sh -- honeypot settings
SSHPOT_PORTS="$pot_ports"
SSHPOT_LOG=/var/log/sshpot/attempts.jsonl
SSHPOT_KEYS=/var/lib/sshpot
SSHPOT_IGNORE="127.0.0.1 ::1 $ADMIN_IPS $self"
SSHPOT_VERSION="${banner:-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5}"
PYTHONWARNINGS=ignore
PYTHONUTF8=1
EOF
  chmod 644 "$POT_ENV"
  env_set HONEYPOT_PORTS "$pot_ports"
  for p in $pot_ports; do fw_open "$p"; done

  # ---- systemd units
  say "Installing services"
  local u
  for u in $UNITS; do install_unit "$u"; done
  install -d -m 755 /etc/systemd/system/sshwatch.service.d
  install -m 644 "$FILES/sshwatch-hardening.conf" /etc/systemd/system/sshwatch.service.d/hardening.conf
  systemctl daemon-reload
  systemctl enable --now sshwatch-geoip.timer >/dev/null 2>&1 || warn "could not enable the weekly GeoIP update timer"
  [ "$geo_bg" = 0 ] || systemctl start --no-block sshwatch-geoip.service || true
  systemctl enable --now sshwatch-fw.timer >/dev/null 2>&1 || warn "could not enable sshwatch-fw.timer"
  /usr/local/sbin/sshwatch-fw || true

  if [ "$NO_SCAN" = 1 ]; then
    systemctl disable --now sshwatch-nft.timer sshwatch-nft.service >/dev/null 2>&1 || true
    nft delete table inet sshwatch 2>/dev/null || true
    rm -f /etc/rsyslog.d/10-sshwatch-scan.conf
  elif ! command -v nft >/dev/null; then
    warn "nftables is not available: port-scan logging disabled"
  else
    install -m 644 "$FILES/rsyslog-scan.conf" /etc/rsyslog.d/10-sshwatch-scan.conf
    systemctl restart rsyslog >/dev/null 2>&1 || true
    if /usr/local/sbin/sshwatch-nft-update >/dev/null 2>&1; then
      systemctl enable --now sshwatch-nft.timer >/dev/null 2>&1 || true
      ok "port-scan logging on (log-only nftables rule, refreshed every 5 min)"
    else
      systemctl disable --now sshwatch-nft.timer >/dev/null 2>&1 || true
      warn "this kernel does not accept the nftables rule (container VPS?); port-scan logging disabled"
    fi
  fi

  start_service sshpot
  start_service sshwatch "http://$LISTEN/health"
  ok "dashboard up on http://$LISTEN  ·  honeypot on $pot_ports"

  # keep a copy of the installer next to the app for --finish-ssh-move / --status / --uninstall
  if [ "$HERE" != "$APP_DIR/installer" ]; then
    rm -rf "$APP_DIR/installer"; install -d -m 755 "$APP_DIR/installer"
    cp -a "$HERE/." "$APP_DIR/installer/"
  fi
  ln -sf "$APP_DIR/installer/install.sh" "$APP_DIR/install.sh"
  echo "version=$SW_VERSION installed=$(date -u +%FT%TZ) python=$PY" > "$STATE"

  # ---- SSH port move (only if the admin wants the honeypot on 22 and sshd still holds it)
  if echo " $HONEYPOT_PORTS " | grep -q " 22 " && { echo " $(sshd_ports) " | grep -q " 22 " || sshd_holds_22; }; then
    say "Moving the real SSH server off port 22 (step 1 of 2: add port $SSH_PORT)"
    ssh_phase1 "$SSH_PORT"
    pip="$(public_ip_guess)"
    cat <<EOF

  ${c_b}${c_yel}Keep THIS session open.${c_0} In a NEW terminal, log in on the new port:

      ${c_b}ssh -p $SSH_PORT ${SUDO_USER:-root}@${pip:-<server-ip>}${c_0}

  If your provider has its own firewall / security group (AWS, GCP, Oracle, Azure,
  Hetzner, Vultr, Contabo...), allow TCP $SSH_PORT there first.
EOF
    if [ "$ASSUME_YES" = 1 ] && [ "$TAKE_22" = 1 ]; then
      warn "--take-port-22: skipping the login test as requested"
      finish_move
    elif ask_yes "Did the login on port $SSH_PORT work?"; then
      finish_move
    else
      warn "port 22 stays with the real sshd for now (sshd listens on: $(sshd_ports))"
      warn "after a successful login on $SSH_PORT run:  sudo bash $APP_DIR/install.sh --finish-ssh-move"
    fi
  else
    f2b_note "$SSH_PORT"
  fi

  [ -n "$pip" ] || pip="$(public_ip_guess)"
  cat <<EOF

${c_grn}${c_b}SSHWATCH is running.${c_0}
  dashboard (local):  http://$LISTEN       explorer: http://$LISTEN/explore
  real SSH port:      $(sshd_ports)
  honeypot ports:     $(sed -n 's/^SSHPOT_PORTS=//p' "$POT_ENV" | tr -d '"')
  settings:           $ENV_FILE   (Telegram / AbuseIPDB keys go here, then: systemctl restart sshwatch)
  status / remove:    sudo bash $APP_DIR/install.sh --status | --uninstall

Publish it with a reverse proxy to http://$LISTEN -- ready-made configs:
  $APP_DIR/examples/nginx.conf   $APP_DIR/examples/Caddyfile   $APP_DIR/examples/openlitespeed.txt
Quick look without a proxy:  ssh -p $(sshd_ports | awk '{print $NF}') -L 8787:$LISTEN root@${pip:-<server-ip>}  then open http://localhost:8787
EOF
}

case "$MODE" in
  status) do_status ;;
  uninstall) do_uninstall ;;
  finish) [ -f "$POT_ENV" ] || die "not installed yet"; PY="$(sed -n 's/.*python=//p' "$STATE" 2>/dev/null)"; PY="${PY:-/usr/bin/python3}"; finish_move ;;
  install) do_install ;;
esac
