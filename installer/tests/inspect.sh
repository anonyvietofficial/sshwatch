#!/usr/bin/env bash
# show the honeypot's raw log next to what the dashboard stored
echo "honeypot log lines: $(grep -c . /var/log/sshpot/attempts.jsonl)"
grep "${1:-simbot2222}" /var/log/sshpot/attempts.jsonl | cut -c1-170
echo "--- dashboard, newest events:"
curl -s '127.0.0.1:8787/api/archive/events?limit=12' | python3 -c '
import sys, json
for r in json.load(sys.stdin)["rows"]:
    print(r["id"], r["ip"], r["type"], r["user"], (r["detail"] or "")[:50])'
echo "--- sshwatch journal:"
journalctl -u sshwatch --since "-15 min" --no-pager | tail -5
