#!/usr/bin/env python3
"""Authorized rollback control for replay gate v3 (2026-12-16).

Why this exists, separate from gate1_ingress.py: a rollback binary
(pre-v3 code) does not know the replay hold store exists, so no mode
inside the new code -- flag off, or the simulated non-enforcing
switch -- is evidence about an actual rollback. The pause must be
enforced independently of the ingress binary being rolled back to:

1. ``preflight`` is the authorized rollback gate, with admission
   fencing (DI exact-head finding, 2026-12-16): it FIRST engages
   the fence -- pause sentinel plus the ``replay_admission_fence``
   row in the hold store, in a write transaction -- and only THEN
   checks the queue, draining in-flight admissions (old-path
   in-flight count, PENDING reservations) up to a timeout. It
   authorizes launching the rollback binary ONLY at zero
   PENDING/UNKNOWN and zero in-flight, and the fence STAYS engaged
   through the launch: a new admission either landed before the
   fence (counted, preflight drains/refuses) or after it (held by
   the fence check inside its insert transaction / in-flight
   registration, no allocation). There is no window between the
   queue-empty check and the binary launch. While any hold is
   unresolved -- or the store is missing/unreadable/corrupt, or
   the drain cannot be verified -- it refuses and (with ``--exec``)
   never launches the rollback command. Availability yields; a
   hold is never bypassed by changing binaries.
   Launch authorization additionally requires an explicit
   read-back confirmation that the block is ACTIVE -- fence row
   engaged=1 in the store AND sentinel present -- immediately
   before authorizing; an empty queue alone proves neither, and
   an unconfirmed fence refuses (``fence_not_confirmed``).
2. The pause sentinel (default ``<db>.authorizations-paused``) is a
   filesystem control-plane signal checked by gate1_ingress in EVERY
   mode (v3 on, flag off, simulated or not) before any
   authorization. It is engaged/released only through this tool;
   release is refused while unresolved holds remain or the store
   cannot be read. Release ALSO requires handoff verification:
   either the handoff record written by ``preflight --exec``
   (launch command exited 0 under the fence) or an explicit
   operator attestation (``--handoff-confirmed`` /
   ``handoff_confirmed=True``). An empty queue alone does not
   prove the handoff completed; without verification release
   refuses (``handoff_not_verified``) and the fence stays up.
   A consumed handoff record is removed so it cannot authorize
   a later release.
3. Every engage / release / preflight decision is appended as one
   JSON line to ``<sentinel>.log`` with operator attribution.
   Attribution is accountability, not proof.

Operator procedure for rollback: run
``rollback_control.py preflight --db <replay-db> --operator <id>
--exec <rollback command...>``. Exit 0 = authorized (the command
was launched UNDER the engaged fence); exit 3 = refused, fence
engaged, resolve the queue through recorded operator resolutions,
then re-run preflight. After the handoff is confirmed (rollback
binary up, old binary stopped) -- or if the rollback is aborted --
run ``release --handoff-confirmed``: it clears the fence only
when the queue is verifiably empty, nothing is in flight, and
the handoff is verified (record or operator attestation). Rolling back by
launching the old binary any other way is unauthorized while holds
exist -- this tool is the control, and the fence/sentinel keep the
current binary paused in the meantime.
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


def _fence_conn(db_path: str):
    conn = sqlite3.connect(db_path, isolation_level=None, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS replay_admission_fence ("
        " id INTEGER PRIMARY KEY CHECK(id=1),"
        " engaged INTEGER NOT NULL DEFAULT 0,"
        " in_flight INTEGER NOT NULL DEFAULT 0,"
        " operator TEXT, reason TEXT, engaged_at REAL)")
    conn.execute(
        "INSERT OR IGNORE INTO replay_admission_fence"
        " (id, engaged, in_flight) VALUES (1, 0, 0)")
    return conn


def engage_fence(db_path: str, operator: str, reason: str) -> bool:
    """Engage the DB admission fence in one write transaction.

    Serializes against admission insert / in-flight registration
    transactions in the same store: anything admitted before this
    commits is counted by the drain check; anything after sees
    the fence and is held. False = store unavailable (fail closed).
    """
    if not db_path or not os.path.exists(db_path):
        return False
    try:
        conn = _fence_conn(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE replay_admission_fence SET engaged=1,"
                " operator=?, reason=?, engaged_at=? WHERE id=1",
                (operator, reason, time.time()))
            conn.execute("COMMIT")
            return True
        finally:
            conn.close()
    except sqlite3.Error:
        return False


def fence_state(db_path: str) -> Optional[dict]:
    """{engaged, in_flight, pending, unknown} or None if the store
    cannot be read (fail closed: None is never 'empty')."""
    if not db_path or not os.path.exists(db_path):
        return None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            counts = dict(conn.execute(
                "SELECT state, COUNT(*) FROM replay_records"
                " WHERE state IN ('PENDING','UNKNOWN')"
                " GROUP BY state").fetchall())
            try:
                row = conn.execute(
                    "SELECT engaged, in_flight"
                    " FROM replay_admission_fence WHERE id=1").fetchone()
            except sqlite3.Error:
                row = None  # pre-fence store: not proven fenced
            if row is None:
                return {"engaged": False, "in_flight": 0,
                        "pending": counts.get("PENDING", 0),
                        "unknown": counts.get("UNKNOWN", 0),
                        "fence_table": False}
            return {"engaged": bool(row[0]), "in_flight": int(row[1]),
                    "pending": counts.get("PENDING", 0),
                    "unknown": counts.get("UNKNOWN", 0),
                    "fence_table": True}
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


def confirm_fence_active(db_path: str,
                         sentinel: Optional[str] = None) -> dict:
    """Explicit read-back that the admission block is ACTIVE.

    Both halves must verify independently: the fence row in the
    store reads engaged=1, and the pause sentinel exists with a
    parseable payload. Anything else -- missing store, missing
    fence table, engaged=0, missing/corrupt sentinel -- is NOT
    confirmed. An empty queue is not evidence the block is up.
    """
    sentinel = sentinel or default_sentinel(db_path)
    state = fence_state(db_path)
    fence_row = bool(state and state.get("fence_table")
                     and state.get("engaged"))
    sentinel_ok = False
    if pause_engaged(sentinel):
        try:
            with open(sentinel, encoding="utf-8") as fh:
                sentinel_ok = isinstance(json.load(fh), dict)
        except (OSError, ValueError):
            sentinel_ok = False
    return {"confirmed": fence_row and sentinel_ok,
            "fence_row_engaged": fence_row,
            "sentinel_present": sentinel_ok, "fence": state}


def default_handoff_record(sentinel: str) -> str:
    return sentinel + ".handoff.json"


def write_handoff_record(sentinel: str, record: dict) -> str:
    path = default_handoff_record(sentinel)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(record, fh, sort_keys=True)
        fh.write("\n")
    _append_log(sentinel, {"event": "handoff_recorded", **record})
    return path


def verify_handoff(db_path: str, sentinel: str,
                   handoff_confirmed: bool = False) -> dict:
    """Handoff-complete verification for release.

    Verified only by (a) explicit operator attestation, or
    (b) a handoff record from ``preflight --exec`` for THIS db
    whose launch command exited 0. Missing/corrupt/mismatched/
    failed records do not verify.
    """
    if handoff_confirmed:
        return {"verified": True, "via": "operator_attestation"}
    path = default_handoff_record(sentinel)
    try:
        with open(path, encoding="utf-8") as fh:
            record = json.load(fh)
    except (OSError, ValueError):
        return {"verified": False, "via": None}
    if isinstance(record, dict) and record.get("completed") is True \
            and record.get("exit_code") == 0 \
            and record.get("db_path") == db_path:
        return {"verified": True, "via": "handoff_record",
                "record": record}
    return {"verified": False, "via": None}


def engage_pause(db_path: str, operator: str, reason: str,
                 sentinel: Optional[str] = None) -> dict:
    sentinel = sentinel or default_sentinel(db_path)
    engage_fence(db_path, operator, reason)
    count = unresolved_count(db_path)
    payload = {"operator": operator, "reason": reason,
               "unresolved": count, "db_path": db_path,
               "engaged_at": time.time()}
    with open(sentinel, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, sort_keys=True)
        fh.write("\n")
    _append_log(sentinel, {"event": "pause_engaged", **payload})
    return {"paused": True, "sentinel": sentinel, "unresolved": count,
            "fence_confirmed":
                confirm_fence_active(db_path, sentinel)["confirmed"]}


def release_pause(db_path: str, operator: str,
                  sentinel: Optional[str] = None,
                  handoff_confirmed: bool = False) -> dict:
    """Release fence + sentinel only when verifiably empty AND
    the handoff is verified (record or operator attestation).

    The empty check and the fence clear happen in ONE write
    transaction, so an admission cannot slip between them: it
    either registered before (in_flight/PENDING > 0, release
    refused) or after (fence cleared, normal admission). Refusal
    leaves fence and sentinel engaged.
    """
    sentinel = sentinel or default_sentinel(db_path)
    handoff = verify_handoff(db_path, sentinel, handoff_confirmed)
    if not handoff["verified"]:
        state = fence_state(db_path)
        unresolved = None if state is None else (
            state["pending"] + state["unknown"])
        _append_log(sentinel, {"event": "pause_release_refused",
                               "operator": operator,
                               "reason": "handoff_not_verified",
                               "unresolved": unresolved,
                               "fence": state, "db_path": db_path})
        return {"paused": pause_engaged(sentinel), "released": False,
                "reason": "handoff_not_verified",
                "sentinel": sentinel, "unresolved": unresolved,
                "fence": state, "handoff": handoff}
    state = None
    cleared = False
    if db_path and os.path.exists(db_path):
        try:
            conn = _fence_conn(db_path)
            try:
                conn.execute("BEGIN IMMEDIATE")
                counts = dict(conn.execute(
                    "SELECT state, COUNT(*) FROM replay_records"
                    " WHERE state IN ('PENDING','UNKNOWN')"
                    " GROUP BY state").fetchall())
                row = conn.execute(
                    "SELECT engaged, in_flight"
                    " FROM replay_admission_fence WHERE id=1").fetchone()
                state = {"engaged": bool(row[0]),
                         "in_flight": int(row[1]),
                         "pending": counts.get("PENDING", 0),
                         "unknown": counts.get("UNKNOWN", 0)}
                if state["pending"] == 0 and state["unknown"] == 0 \
                        and state["in_flight"] == 0:
                    conn.execute(
                        "UPDATE replay_admission_fence SET engaged=0,"
                        " operator=?, reason='released', engaged_at=?"
                        " WHERE id=1", (operator, time.time()))
                    cleared = True
                conn.execute("COMMIT")
            finally:
                conn.close()
        except sqlite3.Error:
            state, cleared = None, False
    if not cleared:
        unresolved = None if state is None else (
            state["pending"] + state["unknown"])
        _append_log(sentinel, {"event": "pause_release_refused",
                               "operator": operator,
                               "unresolved": unresolved,
                               "fence": state, "db_path": db_path})
        return {"paused": pause_engaged(sentinel), "released": False,
                "reason": "queue_not_empty_or_store_unavailable",
                "sentinel": sentinel, "unresolved": unresolved,
                "fence": state, "handoff": handoff}
    if pause_engaged(sentinel):
        os.remove(sentinel)
    record_path = default_handoff_record(sentinel)
    if os.path.exists(record_path):
        os.remove(record_path)  # consumed: cannot re-authorize
    _append_log(sentinel, {"event": "pause_released",
                           "operator": operator, "unresolved": 0,
                           "handoff_via": handoff["via"],
                           "db_path": db_path})
    return {"paused": False, "released": True,
            "sentinel": sentinel, "unresolved": 0, "fence": state,
            "handoff": handoff}


def preflight(db_path: str, operator: str,
              sentinel: Optional[str] = None,
              drain_timeout_seconds: float = 30.0) -> dict:
    """Fence admissions, drain, then authorize a rollback launch.

    Sequence (no check-then-launch window):
    1. Engage sentinel + DB admission fence FIRST.
    2. Drain: wait (bounded) for in-flight admissions and PENDING
       reservations to finish; UNKNOWN refuses immediately (only a
       recorded resolution clears it). Unreadable store refuses.
    3. Authorize ONLY at zero unresolved and zero in-flight, with
       the fence STILL engaged -- the caller launches the rollback
       binary under the fence and releases it only after handoff
       is confirmed (release_pause, verifiably empty).
    """
    sentinel = sentinel or default_sentinel(db_path)
    engage_pause(db_path, operator,
                 "rollback preflight: admission fence engaged",
                 sentinel=sentinel)
    confirmation = confirm_fence_active(db_path, sentinel)
    if not confirmation["confirmed"]:
        # The block could not be read back as active (store
        # missing/unreadable, fence row not engaged, sentinel
        # absent/corrupt): refuse. An empty queue proves neither
        # the fence nor the launch safety.
        state = confirmation["fence"]
        reason = "store_unavailable" if state is None \
            or not state.get("fence_table", False) \
            else "fence_not_confirmed"
        _append_log(sentinel, {"event": "rollback_refused",
                               "operator": operator,
                               "unresolved": None, "reason": reason,
                               "fence_confirmation": confirmation,
                               "db_path": db_path})
        return {"authorized": False, "unresolved": None,
                "reason": reason, "sentinel": sentinel,
                "fence": state, "fence_confirmed": False}
    state = fence_state(db_path)
    if state is None or not state.get("fence_table", False):
        # engage_pause already tried the fence; if the store is
        # missing/unreadable the sentinel alone is engaged and we
        # refuse -- an unverifiable fence never authorizes.
        if state is not None and state.get("fence_table"):
            pass
        else:
            _append_log(sentinel, {"event": "rollback_refused",
                                   "operator": operator,
                                   "unresolved": None,
                                   "reason": "store_unavailable",
                                   "db_path": db_path})
            return {"authorized": False, "unresolved": None,
                    "reason": "store_unavailable",
                    "sentinel": sentinel, "fence": state}
    deadline = time.time() + max(0.0, drain_timeout_seconds)
    while True:
        state = fence_state(db_path)
        if state is None:
            reason = "store_unavailable"
            break
        if state["unknown"] > 0:
            reason = "unresolved_holds"
            break
        if state["pending"] == 0 and state["in_flight"] == 0:
            # Final explicit confirmation, immediately before
            # authorizing launch: block read back ACTIVE.
            confirmation = confirm_fence_active(db_path, sentinel)
            if not confirmation["confirmed"]:
                _append_log(sentinel,
                            {"event": "rollback_refused",
                             "operator": operator, "unresolved": 0,
                             "reason": "fence_not_confirmed",
                             "fence_confirmation": confirmation,
                             "db_path": db_path})
                return {"authorized": False, "unresolved": 0,
                        "reason": "fence_not_confirmed",
                        "sentinel": sentinel, "fence": state,
                        "fence_confirmed": False}
            _append_log(sentinel, {"event": "rollback_authorized",
                                   "operator": operator,
                                   "unresolved": 0, "fence": state,
                                   "fence_confirmed": True,
                                   "db_path": db_path})
            return {"authorized": True, "unresolved": 0,
                    "sentinel": sentinel, "fence": state,
                    "fence_confirmed": True}
        if time.time() >= deadline:
            reason = "drain_timeout"
            break
        time.sleep(0.05)
    unresolved = None if state is None else (
        state["pending"] + state["unknown"])
    _append_log(sentinel, {"event": "rollback_refused",
                           "operator": operator,
                           "unresolved": unresolved,
                           "reason": reason, "fence": state,
                           "db_path": db_path})
    return {"authorized": False, "unresolved": unresolved,
            "reason": reason, "sentinel": sentinel, "fence": state}


def status(db_path: str, sentinel: Optional[str] = None) -> dict:
    sentinel = sentinel or default_sentinel(db_path)
    return {"db_path": db_path, "sentinel": sentinel,
            "paused": pause_engaged(sentinel),
            "unresolved": unresolved_count(db_path),
            "fence": fence_state(db_path),
            "fence_confirmed":
                confirm_fence_active(db_path, sentinel)["confirmed"]}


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
        if name == "release":
            p.add_argument("--handoff-confirmed", action="store_true",
                           help="operator attestation that the"
                                " rollback handoff is complete")
        if name == "preflight":
            p.add_argument("--drain-timeout", type=float, default=30.0)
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
        result = release_pause(args.db, args.operator, args.sentinel,
                               handoff_confirmed=args.handoff_confirmed)
        print(json.dumps(result, sort_keys=True))
        return EXIT_AUTHORIZED if result["released"] else EXIT_REFUSED
    result = preflight(args.db, args.operator, args.sentinel,
                       drain_timeout_seconds=args.drain_timeout)
    print(json.dumps(result, sort_keys=True))
    if not result["authorized"]:
        return EXIT_REFUSED  # rollback command is never launched
    if args.exec:
        sentinel = args.sentinel or default_sentinel(args.db)
        returncode = subprocess.run(args.exec).returncode
        write_handoff_record(sentinel, {
            "operator": args.operator, "db_path": args.db,
            "command": args.exec, "exit_code": returncode,
            "completed": returncode == 0, "at": time.time(),
            "fence_confirmed_at_launch": result["fence_confirmed"]})
        return returncode
    return EXIT_AUTHORIZED


if __name__ == "__main__":
    sys.exit(main())
