#!/usr/bin/env bash
# Attack this machine from a separate network namespace (traffic arrives on a veth like internet traffic).
# usage: attack_ns.sh PORT...
export PYTHONWARNINGS=ignore
T="$(cd "$(dirname "$0")" && pwd)"
ip netns add swatk 2>/dev/null
ip link add swv0 type veth peer name swv1 2>/dev/null && ip link set swv1 netns swatk
ip addr add 45.67.90.1/24 dev swv0 2>/dev/null; ip link set swv0 up
ip netns exec swatk ip addr add 45.67.90.20/24 dev swv1 2>/dev/null
ip netns exec swatk ip link set swv1 up; ip netns exec swatk ip link set lo up
for port in "$@"; do
  MARK="simbot$port$RANDOM"
  echo "--- honeypot port $port (attacker 45.67.90.20):"
  MARK=$MARK SRC=45.67.90.20 DST=45.67.90.1 ip netns exec swatk python3 "$T/attack_sim.py" attack "$port"
  MARK=$MARK python3 "$T/attack_sim.py" check
done
echo "--- port scan of closed ports 3389 6379 23 from the attacker:"
for p in 3389 6379 23; do ip netns exec swatk timeout 1 bash -c "exec 3<>/dev/tcp/45.67.90.1/$p" 2>/dev/null; done
sleep 6
curl -s '127.0.0.1:8787/api/archive/events?type=scan&limit=5' | python3 -c 'import sys,json;[print("  recorded:",r["ip"],r["type"],r["detail"],"|",r["method"]) for r in json.load(sys.stdin)["rows"] if r["ip"]=="45.67.90.20"]'
