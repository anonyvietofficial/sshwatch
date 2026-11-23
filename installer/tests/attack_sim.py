"""Brute-force bot simulator for testing an SSHWATCH install.

  attack:  SRC=45.67.90.20 DST=45.67.90.1 MARK=x python3 attack_sim.py attack PORT
  check:   MARK=x python3 attack_sim.py check [DASHBOARD_URL]
"""
import asyncio
import json
import os
import sys
import time
import urllib.request

MODE = sys.argv[1]
MARK = os.environ.get("MARK", "simbot")


async def try_login(dst, src, port, user, pw):
    import asyncssh
    try:
        async with asyncssh.connect(dst, port, local_addr=(src, 0), username=user, password=pw,
                                    known_hosts=None, client_keys=None, agent_path=None, login_timeout=20) as c:
            r = await c.run("uname -a; cat /proc/cpuinfo | grep name | head -1; echo %s" % MARK, timeout=20)
            return "LOGIN: " + (r.stdout or "").strip().replace("\n", " | ")[:150]
    except asyncssh.PermissionDenied:
        return "denied"
    except Exception as e:  # noqa
        return "error %r" % e


if MODE == "attack":
    port = int(sys.argv[2])
    src, dst = os.environ["SRC"], os.environ["DST"]

    async def main():
        print("  wrong password ->", await try_login(dst, src, port, MARK, "hunter2-" + MARK))
        print("  weak password  ->", await try_login(dst, src, port, "root", "123456"))
    asyncio.run(main())
else:
    url = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8787"
    time.sleep(9)
    with urllib.request.urlopen(url + "/api/archive/events?limit=100") as r:
        rows = json.load(r)["rows"]
    mine = [r for r in rows if MARK in "%s %s %s" % (r.get("user"), r.get("pass"), r.get("detail"))]
    for r in mine:
        print("  recorded:", r["ip"], r["type"], r["user"], r.get("pass"), (r.get("detail") or "")[:60], "|", r.get("method"))
    ok = any(r["type"] == "failed" and r["user"] == MARK for r in mine) and any(r["type"] == "cmd" for r in mine)
    print("  RESULT:", "PASS" if ok else "FAIL")
