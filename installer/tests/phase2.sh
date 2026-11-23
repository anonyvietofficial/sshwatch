#!/usr/bin/env bash
# test: hand port 22 to the honeypot, then attack it and port-scan from a separate network
# namespace that plays the attacker (traffic arrives on a veth, like from the internet)
export PYTHONWARNINGS=ignore
T="$(dirname "$0")"
/opt/sshwatch/install.sh --finish-ssh-move 2>&1 | tail -6
echo "--- listeners:"
ss -Hltnp | grep -E ':(22|2222|52022|8787) ' | awk '{print $4, $6}'
echo "--- banner on 22: $(timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/22; head -c 60 <&3' | tr -d '\r\n')"
echo "--- sshd ports: $(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | tr '\n' ' ')"
echo "--- attack on 22:"
python3 "$T/attack_sim.py" 22 | tail -2

echo "--- port scan from an attacker namespace (45.67.90.20 -> 45.67.90.1):"
ip netns add swatk 2>/dev/null
ip link add swv0 type veth peer name swv1 2>/dev/null
ip link set swv1 netns swatk 2>/dev/null
ip addr add 45.67.90.1/24 dev swv0 2>/dev/null; ip link set swv0 up
ip netns exec swatk ip addr add 45.67.90.20/24 dev swv1 2>/dev/null
ip netns exec swatk ip link set swv1 up; ip netns exec swatk ip link set lo up
/usr/local/sbin/sshwatch-nft-update >/dev/null
for p in 3389 6379 23 5900; do
  ip netns exec swatk timeout 1 bash -c "exec 3<>/dev/tcp/45.67.90.1/$p" 2>/dev/null
done
echo "    ssh from the attacker namespace to port 22 (honeypot):"
ip netns exec swatk timeout 4 bash -c 'exec 3<>/dev/tcp/45.67.90.1/22; head -c 40 <&3' | tr -d '\r\n'; echo
sleep 3
echo "    scan log:"; tail -2 /var/log/sshwatch-scan.log 2>/dev/null | cut -c1-150
sleep 4
curl -s '127.0.0.1:8787/api/archive/list?kind=port' | python3 -c 'import sys,json;d=json.load(sys.stdin);print("    ports recorded:",[r["key"] for r in d["rows"]])'
ip netns del swatk 2>/dev/null; ip link del swv0 2>/dev/null
