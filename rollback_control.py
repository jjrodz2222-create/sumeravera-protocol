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
   a later release. Handoff ownership is exclusive: preflight
   claims the fence with a one-time handoff token (only its
   SHA-256 hash is stored); release while owned requires that
   token (or the post-launch handoff record carrying its hash),
   so a concurrent release between authorization and launch --
   without the token -- is refused and the fence stays up.
   Engagement is fail-closed everywhere: if engaging the fence
   does not positively succeed, engage/preflight report failure
   and never authorize, drain, or launch on an empty queue.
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
import hashlib
import json
import os
import sqlite3
import secrets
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
    cols = {r[1] for r in conn.execute(
        "PRAGMA table_info(replay_admission_fence)")}
    if "owner_token_hash" not in cols:
        conn.execute("ALTER TABLE replay_admission_fence"
                     " ADD COLUMN owner_token_hash TEXT")
    if "lifecycle" not in cols:
        conn.execute("ALTER TABLE replay_admission_fence"
                     " ADD COLUMN lifecycle TEXT NOT NULL"
                     " DEFAULT 'idle'")
    return conn


def _token_hash(token: Optional[str]) -> Optional[str]:
    if not token:
        return None
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def engage_fence(db_path: str, operator: str, reason: str,
                 token: Optional[str] = None) -> bool:
    """Engage the DB admission fence in one write transaction.

    Serializes against admission insert / in-flight registration
    transactions in the same store: anything admitted before this
    commits is counted by the drain check; anything after sees
    the fence and is held. False = engagement did NOT positively
    succeed (store unavailable, write failed, or -- with a token
    -- the fence is already owned by a different handoff token).
    Callers must fail closed on False; it is never 'probably up'.
    With a token, ownership is claimed atomically in the same
    transaction: an unowned fence is claimed, the same token
    re-engages, a different owner's fence is refused untouched.
    """
    if not db_path or not os.path.exists(db_path):
        return False
    try:
        conn = _fence_conn(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            if token:
                cur = conn.execute(
                    "UPDATE replay_admission_fence SET engaged=1,"
                    " operator=?, reason=?, engaged_at=?,"
                    " owner_token_hash=?, lifecycle='claimed'"
                    " WHERE id=1 AND (owner_token_hash IS NULL"
                    " OR owner_token_hash=?)"
                    " AND lifecycle IN ('idle','claimed')",
                    (operator, reason, time.time(),
                     _token_hash(token), _token_hash(token)))
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK")
                    return False
            else:
                cur = conn.execute(
                    "UPDATE replay_admission_fence SET engaged=1,"
                    " operator=?, reason=?, engaged_at=? WHERE id=1"
                    " AND lifecycle IN ('idle','claimed')",
                    (operator, reason, time.time()))
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK")
                    return False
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
                    "SELECT engaged, in_flight, owner_token_hash, lifecycle"
                    " FROM replay_admission_fence WHERE id=1").fetchone()
            except sqlite3.Error:
                try:
                    row = conn.execute(
                        "SELECT engaged, in_flight"
                        " FROM replay_admission_fence"
                        " WHERE id=1").fetchone()
                    row = None if row is None else (row[0], row[1], None, "idle")
                except sqlite3.Error:
                    row = None  # pre-fence store: not proven fenced
            if row is None:
                return {"engaged": False, "in_flight": 0,
                        "pending": counts.get("PENDING", 0),
                        "unknown": counts.get("UNKNOWN", 0),
                        "fence_table": False, "owned": False,
                        "owner_token_hash": None,
                        "lifecycle": "idle"}
            return {"engaged": bool(row[0]), "in_flight": int(row[1]),
                    "pending": counts.get("PENDING", 0),
                    "unknown": counts.get("UNKNOWN", 0),
                    "fence_table": True,
                    "owned": row[2] is not None,
                    "owner_token_hash": row[2],
                    "lifecycle": row[3] if len(row) > 3 else "idle"}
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
                         sentinel: Optional[str] = None,
                         token: Optional[str] = None) -> dict:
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
    owner_ok = True
    if token:
        owner_ok = bool(state and state.get("owner_token_hash")
                        == _token_hash(token))
    return {"confirmed": fence_row and sentinel_ok and owner_ok,
            "fence_row_engaged": fence_row,
            "sentinel_present": sentinel_ok,
            "ownership_confirmed": owner_ok, "fence": state}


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
        attested = {"verified": True, "via": "operator_attestation"}
        path = default_handoff_record(sentinel)
        try:
            with open(path, encoding="utf-8") as fh:
                record = json.load(fh)
            if isinstance(record, dict) \
                    and record.get("db_path") == db_path:
                attested["owner_token_hash"] = \
                    record.get("owner_token_hash")
        except (OSError, ValueError):
            pass
        return attested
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
                "record": record,
                "owner_token_hash": record.get("owner_token_hash")}
    # A record from a finished launch attempt still identifies
    # the owning handoff for the ownership check, even when it
    # does not itself verify completion (failed launch).
    owner_hash = record.get("owner_token_hash") \
        if isinstance(record, dict) \
        and record.get("db_path") == db_path else None
    return {"verified": False, "via": None,
            "owner_token_hash": owner_hash}


def engage_pause(db_path: str, operator: str, reason: str,
                 sentinel: Optional[str] = None,
                 token: Optional[str] = None) -> dict:
    """Engage sentinel + fence. Fail-closed: the result reports
    ``fence_engaged`` from engage_fence's actual outcome -- a
    failed engagement is never reported as a successful pause.
    The sentinel is still written (it pauses the current binary
    in every mode), but ``paused`` is True only when BOTH halves
    are confirmed active (and owned, when a token is given)."""
    sentinel = sentinel or default_sentinel(db_path)
    fence_engaged = engage_fence(db_path, operator, reason,
                                 token=token)
    count = unresolved_count(db_path)
    payload = {"operator": operator, "reason": reason,
               "unresolved": count, "db_path": db_path,
               "fence_engaged": fence_engaged,
               "engaged_at": time.time()}
    with open(sentinel, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, sort_keys=True)
        fh.write("\n")
    _append_log(sentinel, {"event": "pause_engaged"
                           if fence_engaged else "pause_engage_failed",
                           **payload})
    confirmed = confirm_fence_active(
        db_path, sentinel, token=token)["confirmed"]
    return {"paused": bool(fence_engaged and confirmed),
            "fence_engaged": fence_engaged,
            "sentinel": sentinel, "unresolved": count,
            "fence_confirmed": confirmed}


def release_pause(db_path: str, operator: str,
                  sentinel: Optional[str] = None,
                  handoff_confirmed: bool = False,
                  handoff_token: Optional[str] = None) -> dict:
    """Release fence + sentinel only when verifiably empty, the
    handoff is verified (record or operator attestation), AND --
    when the fence is owned by a handoff token -- the caller
    proves ownership with that token (or the post-launch handoff
    record carrying its hash). A concurrent release between
    preflight authorization and binary launch, without the
    token, is refused (``handoff_ownership_mismatch``) inside
    the same write transaction that would clear the fence, so
    ownership cannot change between check and clear.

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
                    "SELECT engaged, in_flight, owner_token_hash, lifecycle"
                    " FROM replay_admission_fence WHERE id=1").fetchone()
                state = {"engaged": bool(row[0]),
                         "in_flight": int(row[1]),
                         "pending": counts.get("PENDING", 0),
                         "unknown": counts.get("UNKNOWN", 0),
                         "owned": row[2] is not None,
                         "owner_token_hash": row[2],
                         "lifecycle": row[3]}
                if row[3] == "launching":
                    conn.execute("ROLLBACK")
                    unresolved = state["pending"] + state["unknown"]
                    _append_log(sentinel, {"event": "pause_release_refused", "operator": operator, "reason": "handoff_in_progress", "unresolved": unresolved, "fence": state, "db_path": db_path})
                    return {"paused": True, "released": False, "reason": "handoff_in_progress", "sentinel": sentinel, "unresolved": unresolved, "fence": state, "handoff": handoff}
                presented = _token_hash(handoff_token) \
                    or handoff.get("owner_token_hash")
                if row[2] is not None and presented != row[2]:
                    conn.execute("ROLLBACK")
                    unresolved = state["pending"] + state["unknown"]
                    _append_log(
                        sentinel,
                        {"event": "pause_release_refused",
                         "operator": operator,
                         "reason": "handoff_ownership_mismatch",
                         "unresolved": unresolved, "fence": state,
                         "db_path": db_path})
                    return {"paused": pause_engaged(sentinel),
                            "released": False,
                            "reason": "handoff_ownership_mismatch",
                            "sentinel": sentinel,
                            "unresolved": unresolved,
                            "fence": state, "handoff": handoff}
                if state["pending"] == 0 and state["unknown"] == 0 \
                        and state["in_flight"] == 0:
                    conn.execute(
                        "UPDATE replay_admission_fence SET engaged=0,"
                        " owner_token_hash=NULL, lifecycle='idle',"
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
              drain_timeout_seconds: float = 30.0,
              handoff_token: Optional[str] = None) -> dict:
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
    # Exclusive handoff ownership: claim the fence with a token
    # (generated unless the operator re-presents the token from
    # an earlier refused preflight). Release while owned
    # requires this token, closing the concurrent-release window
    # between authorization and launch. The token is returned
    # to the caller only; the store keeps its hash.
    token = handoff_token or secrets.token_hex(32)
    engaged = engage_pause(
        db_path, operator,
        "rollback preflight: admission fence engaged",
        sentinel=sentinel, token=token)
    if not engaged["fence_engaged"]:
        # Engagement did not positively succeed -- store
        # unavailable, write failed on a readable table, or the
        # fence is owned by another handoff. Fail closed BEFORE
        # any drain: an empty queue never authorizes launch.
        state = fence_state(db_path)
        reason = "handoff_already_owned" if state and state.get(
            "owned") and state.get("owner_token_hash") \
            != _token_hash(token) else \
            "store_unavailable" if state is None else \
            "fence_not_confirmed"
        _append_log(sentinel, {"event": "rollback_refused",
                               "operator": operator,
                               "unresolved": None, "reason": reason,
                               "db_path": db_path})
        return {"authorized": False, "unresolved": None,
                "reason": reason, "sentinel": sentinel,
                "fence": state, "fence_confirmed": False,
                "handoff_token": token}
    confirmation = confirm_fence_active(db_path, sentinel,
                                        token=token)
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
                "fence": state, "fence_confirmed": False,
                "handoff_token": token}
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
                    "sentinel": sentinel, "fence": state,
                    "handoff_token": token}
    deadline = time.time() + max(0.0, drain_timeout_seconds)
    while True:
        state = fence_state(db_path)
        if state is None:
            reason = "store_unavailable"
            break
        if state["unknown"] > 0:
            reason = "unresolved_holds"
            break
        if not state.get("engaged") or state.get(
                "owner_token_hash") != _token_hash(token):
            # Fence dropped or ownership lost mid-drain: the
            # block this preflight claimed is no longer proven
            # up. Refuse; never authorize on a stale claim.
            reason = "fence_not_confirmed"
            break
        if state["pending"] == 0 and state["in_flight"] == 0:
            # Final explicit confirmation, immediately before
            # authorizing launch: block read back ACTIVE and
            # still owned by this handoff token.
            confirmation = confirm_fence_active(db_path, sentinel,
                                                token=token)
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
                        "fence_confirmed": False,
                        "handoff_token": token}
            _append_log(sentinel, {"event": "rollback_authorized",
                                   "operator": operator,
                                   "unresolved": 0, "fence": state,
                                   "fence_confirmed": True,
                                   "db_path": db_path})
            return {"authorized": True, "unresolved": 0,
                    "sentinel": sentinel, "fence": state,
                    "fence_confirmed": True,
                    "handoff_token": token}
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
            "reason": reason, "sentinel": sentinel, "fence": state,
            "handoff_token": token}


def _transition(db_path, token, frm, to):
    if not db_path or not os.path.exists(db_path) or not token:
        return False
    try:
        conn = _fence_conn(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                "UPDATE replay_admission_fence SET lifecycle=?"
                " WHERE id=1 AND engaged=1 AND lifecycle=?"
                " AND owner_token_hash=?",
                (to, frm, _token_hash(token)))
            ok = cur.rowcount == 1
            conn.execute("COMMIT" if ok else "ROLLBACK")
            return ok
        finally:
            conn.close()
    except sqlite3.Error:
        return False


def begin_launch(db_path: str, token: str) -> bool:
    """claimed -> launching, exactly once, even for token holder."""
    return _transition(db_path, token, "claimed", "launching")


def finish_launch(db_path: str, token: str, exit_code: int) -> bool:
    """launching -> launched/failed terminal state."""
    return _transition(db_path, token, "launching",
                       "launched" if exit_code == 0 else "failed")


def recover_launch(db_path: str, operator: str, token: str,
                   sentinel: Optional[str] = None,
                   outcome_confirmed: bool = False) -> dict:
    """Crash recovery: a persisted 'launching' state (process died
    mid-launch) blocks release/duplicate launch indefinitely
    until an operator with the token explicitly attests the
    launch outcome is known; then lifecycle -> 'failed' (fence
    stays engaged) and normal verified release may proceed."""
    sentinel = sentinel or default_sentinel(db_path)
    if not outcome_confirmed:
        return {"recovered": False, "reason": "outcome_not_confirmed"}
    ok = _transition(db_path, token, "launching", "failed")
    _append_log(sentinel, {"event": "launch_recovered" if ok else "launch_recovery_refused", "operator": operator, "db_path": db_path})
    return {"recovered": ok,
            "reason": None if ok else "not_launching_or_token_mismatch"}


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
    for name in ("status", "engage", "release", "preflight", "recover"):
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
            p.add_argument("--handoff-token", default=None,
                           help="handoff token printed by preflight;"
                                " required to release an owned fence")
        if name == "recover":
            p.add_argument("--handoff-token", required=True)
            p.add_argument("--outcome-confirmed", action="store_true")
        if name == "preflight":
            p.add_argument("--drain-timeout", type=float, default=30.0)
            p.add_argument("--handoff-token", default=None,
                           help="re-present the token from an earlier"
                                " refused preflight to resume it")
            p.add_argument("--exec", nargs=argparse.REMAINDER,
                           default=None,
                           help="rollback command, launched only if"
                                " authorized")
    args = parser.parse_args(argv)
    if args.command == "status":
        print(json.dumps(status(args.db, args.sentinel), sort_keys=True))
        return EXIT_AUTHORIZED
    if args.command == "engage":
        token = secrets.token_hex(32)
        result = engage_pause(args.db, args.operator, args.reason,
                              args.sentinel, token=token)
        result["handoff_token"] = token
        print(json.dumps(result, sort_keys=True))
        return EXIT_AUTHORIZED if result["paused"] else EXIT_REFUSED
    if args.command == "release":
        result = release_pause(args.db, args.operator, args.sentinel,
                               handoff_confirmed=args.handoff_confirmed,
                               handoff_token=args.handoff_token)
        print(json.dumps(result, sort_keys=True))
        return EXIT_AUTHORIZED if result["released"] else EXIT_REFUSED
    if args.command == "recover":
        result = recover_launch(args.db, args.operator, args.handoff_token, args.sentinel, outcome_confirmed=args.outcome_confirmed)
        print(json.dumps(result, sort_keys=True))
        return EXIT_AUTHORIZED if result["recovered"] else EXIT_REFUSED
    result = preflight(args.db, args.operator, args.sentinel,
                       drain_timeout_seconds=args.drain_timeout,
                       handoff_token=args.handoff_token)
    if not result["authorized"]:
        print(json.dumps(result, sort_keys=True))
        return EXIT_REFUSED  # rollback command is never launched
    if not args.exec:
        print(json.dumps(result, sort_keys=True))
    if args.exec:
        sentinel = args.sentinel or default_sentinel(args.db)
        # Serialized launch check: fence read back ACTIVE and
        # still owned by this handoff immediately before launch.
        # A concurrent release without the token was refused in
        # its own transaction, so ownership here is exclusive.
        confirmation = confirm_fence_active(
            args.db, sentinel, token=result["handoff_token"])
        if not confirmation["confirmed"] or not begin_launch(args.db, result["handoff_token"]):
            _append_log(sentinel,
                        {"event": "rollback_refused",
                         "operator": args.operator,
                         "reason": "fence_not_confirmed_at_launch",
                         "fence_confirmation": confirmation,
                         "db_path": args.db})
            return EXIT_REFUSED
        returncode = subprocess.run(args.exec).returncode
        finish_launch(args.db, result["handoff_token"], returncode)
        print(json.dumps({k: v for k, v in result.items() if k != "handoff_token"}, sort_keys=True))
        write_handoff_record(sentinel, {
            "operator": args.operator, "db_path": args.db,
            "command": args.exec, "exit_code": returncode,
            "completed": returncode == 0, "at": time.time(),
            "owner_token_hash": _token_hash(result["handoff_token"]),
            "fence_confirmed_at_launch": True})
        return returncode
    return EXIT_AUTHORIZED


if __name__ == "__main__":
    sys.exit(main())
