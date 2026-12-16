#!/usr/bin/env python3
"""Authorized rollback control for replay gate v3 (2026-12-16).

Why this exists, separate from gate1_ingress.py: a rollback binary
(pre-v3 code) does not know the replay hold store exists, so no mode
inside the new code -- flag off, or the simulated non-enforcing
switch -- is evidence about an actual rollback. The pause must be
enforced independently of the ingress binary being rolled back to:

1. ``preflight`` is the authorized rollback gate. It reads the hold
   store directly (sqlite, no ReplayGate import), and authorizes
   launching the rollback binary ONLY when zero PENDING/UNKNOWN
   records are unresolved. While any hold is unresolved -- or the
   store is missing/unreadable/corrupt -- it refuses, engages the
   authorization-pause sentinel, and (with ``--exec``) never launches
   the rollback command. Availability yields; a hold is never
   bypassed by changing binaries.
2. The pause sentinel (default ``<db>.authorizations-paused``) is a
   filesystem control-plane signal checked by gate1_ingress in EVERY
   mode (v3 on, flag off, simulated or not) before any
   authorization. It is engaged/released only through this tool;
   release is refused while unresolved holds remain or the store
   cannot be read.
3. Every engage / release / preflight decision is appended as one
   JSON line to ``<sentinel>.log`` with operator attribution.
   Attribution is accountability, not proof.

Operator procedure for rollback: run
``rollback_control.py preflight --db <replay-db> --operator <id>
--exec <rollback command...>``. Exit 0 = authorized (and the command
was launched); exit 3 = refused, pause engaged, resolve the queue
through recorded operator resolutions, then re-run preflight and
``release``. Rolling back by launching the old binary any other way
is unauthorized while holds exist -- this tool is the control, and
the sentinel keeps the current binary paused in the meantime.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import time
from typing import Optional

EXIT_AUTHORIZED = 0
EXIT_REFUSED = 3


def default_sentinel(db_path: str) -> str:
    return db_path + ".authorizations-paused"


def unresolved_count(db_path: str) -> Optional[int]:
    """PENDING+UNKNOWN count read directly from the store.

    None = store missing/unreadable/corrupt/table absent. Callers
    must treat None as unresolved (fail closed), never as empty.
    """
    if not db_path or not os.path.exists(db_path):
        return None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            row = conn.execute(
                "SELECT COUNT(*) FROM replay_records"
                " WHERE state IN ('PENDING','UNKNOWN')").fetchone()
            return int(row[0])
        finally:
            conn.close()
    except sqlite3.Error:
        return None


def _append_log(sentinel: str, event: dict) -> None:
    event = dict(event, at=time.time())
    with open(sentinel + ".log", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, sort_keys=True) + "\n")


def pause_engaged(sentinel: str) -> bool:
    return bool(sentinel) and os.path.exists(sentinel)


def engage_pause(db_path: str, operator: str, reason: str,
                 sentinel: Optional[str] = None) -> dict:
    sentinel = sentinel or default_sentinel(db_path)
    count = unresolved_count(db_path)
    payload = {"operator": operator, "reason": reason,
               "unresolved": count, "db_path": db_path,
               "engaged_at": time.time()}
    with open(sentinel, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, sort_keys=True)
        fh.write("\n")
    _append_log(sentinel, {"event": "pause_engaged", **payload})
    return {"paused": True, "sentinel": sentinel, "unresolved": count}


def release_pause(db_path: str, operator: str,
                  sentinel: Optional[str] = None) -> dict:
    """Release only when the queue is verifiably empty. Refusal
    leaves the sentinel in place."""
    sentinel = sentinel or default_sentinel(db_path)
    count = unresolved_count(db_path)
    if count is None or count > 0:
        _append_log(sentinel, {"event": "pause_release_refused",
                               "operator": operator,
                               "unresolved": count, "db_path": db_path})
        return {"paused": pause_engaged(sentinel), "released": False,
                "sentinel": sentinel, "unresolved": count}
    if pause_engaged(sentinel):
        os.remove(sentinel)
    _append_log(sentinel, {"event": "pause_released",
                           "operator": operator, "unresolved": 0,
                           "db_path": db_path})
    return {"paused": False, "released": True,
            "sentinel": sentinel, "unresolved": 0}


def preflight(db_path: str, operator: str,
              sentinel: Optional[str] = None) -> dict:
    """Authorize an actual rollback launch, or refuse + engage pause.

    Authorized iff the store is readable AND zero PENDING/UNKNOWN
    are unresolved AND no pause sentinel is engaged. Anything else
    refuses and (re-)engages the pause, so the current binary also
    stops authorizing while the queue is worked.
    """
    sentinel = sentinel or default_sentinel(db_path)
    count = unresolved_count(db_path)
    if count == 0 and not pause_engaged(sentinel):
        _append_log(sentinel, {"event": "rollback_authorized",
                               "operator": operator, "unresolved": 0,
                               "db_path": db_path})
        return {"authorized": True, "unresolved": 0,
                "sentinel": sentinel}
    reason = ("store_unavailable" if count is None
              else "unresolved_holds" if count > 0
              else "pause_engaged")
    engage_pause(db_path, operator,
                 f"rollback preflight refused: {reason}",
                 sentinel=sentinel)
    _append_log(sentinel, {"event": "rollback_refused",
                           "operator": operator, "unresolved": count,
                           "reason": reason, "db_path": db_path})
    return {"authorized": False, "unresolved": count,
            "reason": reason, "sentinel": sentinel}


def status(db_path: str, sentinel: Optional[str] = None) -> dict:
    sentinel = sentinel or default_sentinel(db_path)
    return {"db_path": db_path, "sentinel": sentinel,
            "paused": pause_engaged(sentinel),
            "unresolved": unresolved_count(db_path)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("status", "engage", "release", "preflight"):
        p = sub.add_parser(name)
        p.add_argument("--db", required=True)
        p.add_argument("--sentinel", default=None)
        if name != "status":
            p.add_argument("--operator", required=True)
        if name == "engage":
            p.add_argument("--reason", required=True)
        if name == "preflight":
            p.add_argument("--exec", nargs=argparse.REMAINDER,
                           default=None,
                           help="rollback command, launched only if"
                                " authorized")
    args = parser.parse_args(argv)
    if args.command == "status":
        print(json.dumps(status(args.db, args.sentinel), sort_keys=True))
        return EXIT_AUTHORIZED
    if args.command == "engage":
        print(json.dumps(engage_pause(args.db, args.operator,
                                      args.reason, args.sentinel),
                         sort_keys=True))
        return EXIT_AUTHORIZED
    if args.command == "release":
        result = release_pause(args.db, args.operator, args.sentinel)
        print(json.dumps(result, sort_keys=True))
        return EXIT_AUTHORIZED if result["released"] else EXIT_REFUSED
    result = preflight(args.db, args.operator, args.sentinel)
    print(json.dumps(result, sort_keys=True))
    if not result["authorized"]:
        return EXIT_REFUSED  # rollback command is never launched
    if args.exec:
        return subprocess.run(args.exec).returncode
    return EXIT_AUTHORIZED


if __name__ == "__main__":
    sys.exit(main())
