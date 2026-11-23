#!/usr/bin/env bash
# status -> upgrade (re-run) -> attack -> uninstall -> purge, on an already-installed test box
export PYTHONWARNINGS=ignore
T="$(cd "$(dirname "$0")" && pwd)"
echo "===== status"; /opt/sshwatch/install.sh --status
before="$(md5sum /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null)"
echo "===== upgrade (re-run the bundle)"
bash /root/sshwatch-setup.sh --yes 2>&1 | grep -E 'ERROR|!|✔|Moving'
after="$(md5sum /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null)"
[ "$before" = "$after" ] && echo "  sshd config untouched by upgrade: yes" || echo "  sshd config CHANGED by upgrade"
echo "  brand kept: $(grep ^BRAND /etc/sshwatch/sshwatch.env)  admin kept: $(grep ^ADMIN_IPS /etc/sshwatch/sshwatch.env)"
echo "  honeypot: $(grep ^SSHPOT_PORTS /etc/sshwatch/sshpot.env)   sshd: $(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | tr '\n' ' ')"
echo "  events kept: $(python3 -c "import sqlite3;print(sqlite3.connect('/opt/sshwatch/sshwatch.db').execute('select count(*) from events').fetchone()[0])")"
bash "$T/attack_ns.sh" 22 2>&1 | grep -E 'RESULT|weak'
echo "===== uninstall (keep data)"
/opt/sshwatch/install.sh --uninstall --yes 2>&1 | tail -6
echo "  units left: $(ls /etc/systemd/system | grep -c -E 'sshpot|sshwatch')  nft table: $(nft list table inet sshwatch >/dev/null 2>&1 && echo yes || echo no)"
echo "  listening: $(ss -Hltn | awk '{print $4}' | grep -E ':(22|2222|52022|8787)$' | tr '\n' ' ')"
echo "  data kept: $(ls /opt/sshwatch/sshwatch.db 2>/dev/null)"
echo "===== reinstall over kept data, then purge"
bash /root/sshwatch-setup.sh --yes 2>&1 | grep -E 'ERROR|dashboard up'
echo "  events after reinstall: $(python3 -c "import sqlite3;print(sqlite3.connect('/opt/sshwatch/sshwatch.db').execute('select count(*) from events').fetchone()[0])")"
/opt/sshwatch/install.sh --uninstall --purge --yes 2>&1 | tail -3
echo "  after purge: $(ls -d /opt/sshwatch /opt/sshpot /etc/sshwatch /var/log/sshpot 2>/dev/null | wc -l) dirs left, user sshpot: $(id sshpot >/dev/null 2>&1 && echo exists || echo gone)"
echo "  sshd ports: $(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | tr '\n' ' ')"
