#!/usr/bin/env python3
"""Visible mission worker: drives the Crypto.com overnight mission and streams
every step into the ZEUS mission_events timeline so the cockpit MISSION page
shows live progress.

Loop (every CYCLE seconds):
  1. CT discovery sweep: re-query crt.sh for new crypto.com certificates,
     register and propose any new hosts through the ZEUS API (classified
     against the allowlist; denylist always wins).
  2. Emit a heartbeat event describing what was checked and what changed.
All writes go through the ZEUS API where possible; events go straight to the
mission_events table, which the MISSION workspace renders on its 3s refresh.
"""
import datetime
import json
import sqlite3
import time
import urllib.error
import urllib.request
from pathlib import Path

DB = Path.home() / ".local/share/zeus/zeus.db"
TOKEN = Path.home() / ".local/share/zeus/api-token.txt"
API = "http://127.0.0.1:8765/api/v1/call"
PROJECT = "prj-crypto-com"
CYCLE = 900          # 15 minutes between sweeps
CT_QUERY = "https://crt.sh/?q=%25.crypto.com&output=json"


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def api(cap, method, **params):
    req = urllib.request.Request(
        API,
        data=json.dumps({"capability": cap, "method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + TOKEN.read_text().strip()})
    with urllib.request.urlopen(req, timeout=45) as r:
        return json.load(r)["result"]


def mission_id(db):
    row = db.execute("SELECT id FROM missions WHERE project_id=? AND status IN "
                     "('active','paused') ORDER BY updated DESC LIMIT 1",
                     (PROJECT,)).fetchone()
    return row[0] if row else None


def emit(db, mid, kind, detail):
    db.execute("INSERT INTO mission_events(mission_id, ts, kind, detail_json) "
               "VALUES(?,?,?,?)", (mid, utc(), kind, json.dumps(detail)))
    db.commit()


def ct_names():
    import urllib.error
    last = None
    for attempt in range(3):
        req = urllib.request.Request(
            CT_QUERY, headers={"User-Agent":
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 zeus-mission"})
        try:
            with urllib.request.urlopen(req, timeout=40) as r:
                data = json.load(r)
            break
        except urllib.error.HTTPError as exc:
            last = exc
            time.sleep(20 * (attempt + 1))  # crt.sh rate-limits aggressively
    else:
        raise last
    names = set()
    for row in data:
        for n in (row.get("name_value") or "").split("\n"):
            n = n.strip().lower()
            if n.endswith("crypto.com") and not n.startswith("*."):
                names.add(n)
    return names


def known_hosts(db):
    return {r[0] for r in db.execute(
        "SELECT value FROM assets WHERE project_id=?", (PROJECT,))}


def main():
    db = sqlite3.connect(DB, timeout=30)
    mid = mission_id(db)
    if not mid:
        raise SystemExit("no active mission")
    cycle = 0
    while True:
        cycle += 1
        try:
            emit(db, mid, "worker_cycle", {"cycle": cycle, "note": "sweep starting"})
            names = ct_names()
            new = sorted(names - known_hosts(db))
            registered = 0
            now = utc()
            for host in new:
                cur = db.execute(
                    "INSERT OR IGNORE INTO assets(project_id,value,kind,created) "
                    "VALUES(?,?,?,?)", (PROJECT, host, "host", now))
                registered += cur.rowcount
            db.commit()
            classified = []
            if new:
                try:
                    res = api("mission.intents", "propose", hosts=new[:64])
                    classified = [(r["host"], r["status"]) for r in res["results"]]
                except Exception as exc:
                    emit(db, mid, "worker_error",
                         {"note": f"propose failed: {type(exc).__name__}: {exc}"})
            emit(db, mid, "worker_sweep", {
                "cycle": cycle, "ct_names": len(names), "new_hosts": len(new),
                "registered": registered,
                "classified": dict(classified[:10])})
        except Exception as exc:
            try:
                emit(db, mid, "worker_error",
                     {"note": f"{type(exc).__name__}: {exc}",
                      "next_cycle_in_s": CYCLE})
            except Exception:
                pass
            # A failed sweep (usually crt.sh rate-limiting) must not stall the
            # mission: the heartbeat still proves the worker is alive.
            emit(db, mid, "worker_heartbeat", {"cycle": cycle, "note": "alive"})
        time.sleep(CYCLE)


if __name__ == "__main__":
    main()