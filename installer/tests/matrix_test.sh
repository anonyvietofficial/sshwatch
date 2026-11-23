#!/usr/bin/env bash
# Full installer test on a fresh distro (run as root inside a throwaway VM/WSL distro).
#   bash matrix_test.sh /path/to/sshwatch-setup.sh
# Prints PASS/FAIL lines; the summary is the last line.
SETUP="$1"
T="$(cd "$(dirname "$0")" && pwd)"
export PYTHONWARNINGS=ignore
R=(); pass() { R+=("PASS $*"); echo "PASS $*"; }; fail() { R+=("FAIL $*"); echo "FAIL $*"; }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$name"; else fail "$name"; fi; }
. /etc/os-release; echo "######## $PRETTY_NAME"

# 1) apt is locked by "automatic updates" for 20 s while the installer starts
( command -v flock >/dev/null && flock /var/lib/dpkg/lock-frontend sleep 20 ) &
sleep 1

# 2) install the way the README says: piped into bash, non-interactive
cat "$SETUP" | bash -s -- --yes --admin-ip 203.0.113.7 --brand 'Matrix <Test>' > /tmp/install.log 2>&1
rc=$?; tail -25 /tmp/install.log
[ $rc = 0 ] && pass "install (curl | bash, apt locked at start)" || fail "install exit $rc"
grep -q "another apt/dpkg process" /tmp/install.log && pass "waited for the apt lock" || echo "info: apt lock was not hit"
check "sshwatch active" systemctl is-active --quiet sshwatch
check "sshpot active" systemctl is-active --quiet sshpot
check "geoip timer active" systemctl is-active --quiet sshwatch-geoip.timer
check "dashboard /health" curl -fsS --max-time 5 http://127.0.0.1:8787/health
check "brand escaped on page" bash -c "curl -s http://127.0.0.1:8787/ | grep -q 'Matrix &lt;Test&gt;'"
check "explorer page" bash -c "curl -fs http://127.0.0.1:8787/explore | grep -q '<title>'"
PYX="$(systemctl show -p ExecStart sshwatch | grep -o 'path=[^ ;]*' | head -1 | cut -d= -f2)"
echo "info: runtime python = $PYX ($($PYX -W ignore -c 'import asyncssh,sys;print(sys.version.split()[0], "asyncssh", asyncssh.__version__)'))"
echo "info: sshd ports = $(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | tr '\n' ' ') honeypot = $(grep ^SSHPOT_PORTS /etc/sshwatch/sshpot.env)"
check "phase 1: sshd on 22 and 52022" bash -c "sshd -T | grep -q '^port 52022' && sshd -T | grep -q '^port 22'"

# 3) attacker namespace
ip netns add swatk 2>/dev/null; ip link add swv0 type veth peer name swv1 2>/dev/null && ip link set swv1 netns swatk
ip addr add 45.67.90.1/24 dev swv0 2>/dev/null; ip link set swv0 up
ip netns exec swatk ip addr add 45.67.90.20/24 dev swv1 2>/dev/null; ip netns exec swatk ip link set swv1 up; ip netns exec swatk ip link set lo up
/usr/local/sbin/sshwatch-nft-update >/dev/null 2>&1
attack() {  # attack PORT MARK
  MARK="$2" SRC=45.67.90.20 DST=45.67.90.1 ip netns exec swatk "$PYX" "$T/attack_sim.py" attack "$1"
}
attack 2222 mx2222 | sed 's/^/  /'
# wrong password against the REAL sshd (tests the auth.log parser, traditional or ISO timestamps)
MARK=realsshd SRC=45.67.90.20 DST=45.67.90.1 ip netns exec swatk "$PYX" -c '
import asyncio, asyncssh
async def m():
    try:
        await asyncssh.connect("45.67.90.1", 52022, local_addr=("45.67.90.20", 0), username="mxrealuser",
                               password="nope", known_hosts=None, client_keys=None, agent_path=None)
    except Exception as e:
        print("  real sshd ->", type(e).__name__)
asyncio.run(m())'
for p in 3389 6379; do ip netns exec swatk timeout 1 bash -c "exec 3<>/dev/tcp/45.67.90.1/$p" 2>/dev/null; done
sleep 10
EV="$(curl -s 'http://127.0.0.1:8787/api/archive/events?limit=100')"
has() { echo "$EV" | "$PYX" -c "import sys,json; rows=json.load(sys.stdin)['rows']; sys.exit(0 if any($1 for r in rows) else 1)"; }
check "honeypot 2222: password recorded" has "r['type']=='failed' and r['user']=='mx2222'"
check "honeypot 2222: fake-shell command recorded" has "r['type']=='cmd' and 'mx2222' in (r['detail'] or '')"
check "real sshd failure parsed from auth.log ($(head -c 15 /var/log/auth.log))" has "r['user']=='mxrealuser' and r['detail']=='sshd'"
check "port scan recorded" has "r['type']=='scan' and r['ip']=='45.67.90.20'"

# 4) hand port 22 to the honeypot, attack it
bash /opt/sshwatch/install.sh --finish-ssh-move > /tmp/finish.log 2>&1 && pass "finish-ssh-move" || { fail "finish-ssh-move"; tail -8 /tmp/finish.log; }
check "phase 2: sshd only on 52022" bash -c "[ \"\$(sshd -T | awk '\$1==\"port\"{print \$2}' | tr '\n' ' ')\" = '52022 ' ]"
check "honeypot owns port 22" bash -c "ss -Hltnp 'sport = :22' | grep -q python"
attack 22 mx22 | sed 's/^/  /'; sleep 8
EV="$(curl -s 'http://127.0.0.1:8787/api/archive/events?limit=100')"
check "honeypot 22: password recorded" has "r['type']=='failed' and r['user']=='mx22'"

# 5) upgrade in place (file mode, started with sh), then status, uninstall, purge
sh "$SETUP" --yes > /tmp/upgrade.log 2>&1 && pass "upgrade (started with sh)" || { fail "upgrade"; tail -8 /tmp/upgrade.log; }
check "upgrade kept sshd on 52022 only" bash -c "[ \"\$(sshd -T | awk '\$1==\"port\"{print \$2}' | tr '\n' ' ')\" = '52022 ' ]"
check "upgrade kept honeypot on 22" bash -c "grep -q 'SSHPOT_PORTS=\"22 2222\"' /etc/sshwatch/sshpot.env"
check "status" bash /opt/sshwatch/install.sh --status
bash /opt/sshwatch/install.sh --uninstall --purge --yes > /tmp/uninstall.log 2>&1 && pass "uninstall --purge" || fail "uninstall"
check "after uninstall sshd back on 22" bash -c "sshd -T | grep -q '^port 22'"
check "after uninstall nothing left" bash -c "! ls /opt/sshwatch /etc/sshwatch /etc/systemd/system/sshpot.service 2>/dev/null"
ip netns del swatk 2>/dev/null; ip link del swv0 2>/dev/null
n=$(printf '%s\n' "${R[@]}" | grep -c '^FAIL')
echo "######## $PRETTY_NAME: $(printf '%s\n' "${R[@]}" | grep -c '^PASS') passed, $n failed"
