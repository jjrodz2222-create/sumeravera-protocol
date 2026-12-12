#!/usr/bin/env python3
"""Crash-interruption / lost-acknowledgment recovery evidence (2026-12-12).

Run from the repo root:  python3 tests/test_crash_recovery.py
Also works under pytest (each test_* function is independent).

Pinned to the fail-closed rework content of review commits public
5572f179 / core 890fa7a8. Ordinary write-failure retry (covered by
test_nonce_concurrency.py) does not establish these invariants; each
scenario here interrupts the claim -> ledger append -> claim commit
-> caller acknowledgment sequence at a different point and then
re-presents the identical packet.

Scenarios:
  1. Crash after claim, before ledger append: re-presentation must
     NOT authorize (fail-closed); the claimed row blocks the nonce
     until the 300s prune; after the prune window the packet can
     succeed exactly once.
  2. Crash after ledger append, before claim commit / caller ack
     (lost acknowledgment): re-presentation must not create a second
     authorization or a second committed ledger entry.
  3. Crash after claim commit, ack lost: same invariant.
  4. Ledger append failure mid-transaction (trigger abort inside the
     INSERT): no partial entry, claim released, re-presentation
     succeeds exactly once.
  5. Process-restart simulation: a child process claims (5a) or
     claims+appends (5b) and then dies via os._exit without cleanup;
     the parent (the "restarted" process) re-presents and the same
     invariants must hold from on-disk state alone.

Every scenario asserts: authorization count, committed ledger entries
for the nonce, rejected_attempts rows, nonce state, and ledger chain
validity. Known limitation, named honestly: in scenarios 2/3/5b the
authorization stands in the ledger but the caller who lost the ack
cannot re-obtain a CLEAR by re-presenting; recovery is reading the
committed entry by nonce. That is the exactly-once trade: no
duplicate authorization, at an availability cost for that nonce.
"""
import hashlib
import hmac
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_TMP = tempfile.mkdtemp(prefix="svp_crash_recovery_test_")
os.chdir(_TMP)

os.environ["SUMERAVERA_SECRET_KEY"] = "K" * 32
os.environ.pop("SUMER_SECRET_ZERO_DRIFT", None)
os.environ["SUMER_ALLOW_LEGACY_SIG"] = "0"
os.environ["SUMERAVERA_LEDGER_DB"] = os.path.join(_TMP, "ledger.db")

import local_ledger
import sumeravera_core as core
from sumeravera_core import LedgerError, screen_ingress_packet
from watchlist import Watchlist

KEY = b"K" * 32
PAYLOAD = b'{"action": "state_update"}'
DISABLED = Watchlist.disabled()


def _sig(nonce, ts, payload=PAYLOAD):
    msg = f"{nonce}:{int(ts)}:".encode("utf-8") + payload
    return hmac.new(KEY, msg, hashlib.sha256).hexdigest()


def _fresh_tmp(prefix):
    tmp = tempfile.mkdtemp(prefix=prefix)
    os.chdir(tmp)
    return tmp


def _init_ledger(tmp):
    path = os.path.join(tmp, "ledger.db")
    conn = local_ledger.get_connection(path)
    local_ledger.initialize_ledger(conn)
    conn.close()
    return path


def _in_thread(fn):
    """Run fn in a fresh thread (per-thread nonce-store connection
    opens in the current cwd) and return its result, re-raising."""
    outcome = []

    def worker():
        try:
            outcome.append(("ok", fn()))
        except Exception as e:  # noqa: BLE001 - re-raised below
            outcome.append(("err", e))

    t = threading.Thread(target=worker)
    t.start()
    t.join()
    assert len(outcome) == 1
    kind, value = outcome[0]
    if kind == "err":
        raise value
    return value


def _present(nonce, ledger_path, ts=None):
    ts = time.time() if ts is None else ts

    def go():
        conn = local_ledger.get_connection(ledger_path)
        try:
            return screen_ingress_packet(
                PAYLOAD, _sig(nonce, ts), nonce, ts,
                ledger_conn=conn, watchlist=DISABLED,
            )
        finally:
            conn.close()

    return _in_thread(go)


def _counts(tmp, ledger_path, nonce):
    """(committed ledger entries for nonce, rejected rows, nonce
    state, chain valid)."""
    conn = local_ledger.get_connection(ledger_path)
    try:
        rows = conn.execute("SELECT payload FROM state_ledger").fetchall()
        chain_ok = local_ledger.verify_chain_integrity(conn) is True
    finally:
        conn.close()
    entries = sum(
        1 for (payload,) in rows if json.loads(payload).get("nonce") == nonce
    )
    check = sqlite3.connect(os.path.join(tmp, "nonce_cache.db"))
    try:
        rejected = check.execute(
            "SELECT COUNT(*) FROM rejected_attempts WHERE nonce = ?", (nonce,)
        ).fetchone()[0]
        row = check.execute(
            "SELECT state FROM seen_nonces WHERE nonce = ?", (nonce,)
        ).fetchone()
    finally:
        check.close()
    return entries, rejected, (row[0] if row else None), chain_ok


def _assert_counts(tmp, ledger_path, nonce, entries, rejected, state):
    got = _counts(tmp, ledger_path, nonce)
    assert got == (entries, rejected, state, True), (nonce, got)


def test_1_crash_after_claim_before_append_fail_closed_until_prune():
    tmp = _fresh_tmp("svp_crash_claim_")
    ledger_path = _init_ledger(tmp)
    nonce = "nc-crash-after-claim"
    ts = time.time()

    # Crash point: claim won, process dies before append/release.
    assert _in_thread(lambda: core.claim_nonce(nonce, ts)) is True
    _assert_counts(tmp, ledger_path, nonce, entries=0, rejected=0, state="claimed")

    # Re-presentation must NOT authorize: zero authorizations, zero
    # ledger entries, rejection recorded separately.
    again = _present(nonce, ledger_path)
    assert again.verdict == "EXCLUDED" and again.reason == "replay"
    assert again.verified is False and again.ledger_seq is None
    _assert_counts(tmp, ledger_path, nonce, entries=0, rejected=1, state="claimed")

    # Deterministic passage of the 300s prune window: age the claimed
    # row past NONCE_EXPIRY_SECONDS (equivalent to waiting it out).
    check = sqlite3.connect(os.path.join(tmp, "nonce_cache.db"))
    check.execute(
        "UPDATE seen_nonces SET timestamp = ? WHERE nonce = ?",
        (time.time() - core.NONCE_EXPIRY_SECONDS - 1, nonce),
    )
    check.commit()
    check.close()

    # After prune the packet succeeds exactly once...
    retry = _present(nonce, ledger_path)
    assert retry.verdict == "CLEAR" and retry.verified is True
    _assert_counts(tmp, ledger_path, nonce, entries=1, rejected=1, state="committed")

    # ...and only once.
    replay = _present(nonce, ledger_path)
    assert replay.verdict == "EXCLUDED" and replay.verified is False
    _assert_counts(tmp, ledger_path, nonce, entries=1, rejected=2, state="committed")


def test_2_crash_after_append_before_commit_lost_ack_exactly_once():
    tmp = _fresh_tmp("svp_crash_append_")
    ledger_path = _init_ledger(tmp)
    nonce = "nc-crash-after-append"
    ts = time.time()

    def claim_and_append_then_die():
        assert core.claim_nonce(nonce, ts) is True
        conn = local_ledger.get_connection(ledger_path)
        try:
            core._record_verified_ingress(conn, nonce, ts, None)
        finally:
            conn.close()
        # Crash: no commit_nonce_claim, caller never acked.

    _in_thread(claim_and_append_then_die)
    _assert_counts(tmp, ledger_path, nonce, entries=1, rejected=0, state="claimed")

    # Lost-ack re-presentation: no second authorization, no second
    # committed entry; the one entry stands; rejection audited.
    again = _present(nonce, ledger_path)
    assert again.verdict == "EXCLUDED" and again.reason == "replay"
    assert again.verified is False and again.ledger_seq is None
    _assert_counts(tmp, ledger_path, nonce, entries=1, rejected=1, state="claimed")


def test_3_crash_after_commit_ack_lost_exactly_once():
    tmp = _fresh_tmp("svp_crash_commit_")
    ledger_path = _init_ledger(tmp)
    nonce = "nc-crash-after-commit"

    first = _present(nonce, ledger_path)
    assert first.verdict == "CLEAR" and first.verified is True
    # Ack lost: caller does not know it succeeded and re-presents.
    _assert_counts(tmp, ledger_path, nonce, entries=1, rejected=0, state="committed")

    again = _present(nonce, ledger_path)
    assert again.verdict == "EXCLUDED" and again.reason == "replay"
    assert again.verified is False and again.ledger_seq is None
    _assert_counts(tmp, ledger_path, nonce, entries=1, rejected=1, state="committed")


def test_4_append_failure_mid_transaction_no_partial_entry():
    tmp = _fresh_tmp("svp_crash_midtxn_")
    ledger_path = _init_ledger(tmp)
    nonce = "nc-append-midtxn-failure"

    # Abort inside the INSERT, mid-transaction (after BEGIN IMMEDIATE
    # and the sequence read), not before it.
    conn = local_ledger.get_connection(ledger_path)
    conn.execute(
        "CREATE TRIGGER svp_abort_insert BEFORE INSERT ON state_ledger "
        "BEGIN SELECT RAISE(ABORT, 'simulated mid-transaction failure'); END"
    )
    conn.commit()
    conn.close()

    def present_broken():
        c = local_ledger.get_connection(ledger_path)
        try:
            return screen_ingress_packet(
                PAYLOAD, _sig(nonce, time.time()), nonce, time.time(),
                ledger_conn=c, watchlist=DISABLED,
            )
        finally:
            c.close()

    try:
        _in_thread(present_broken)
        raise AssertionError("expected LedgerError")
    except LedgerError:
        pass

    # No partial entry, claim released, chain still valid.
    _assert_counts(tmp, ledger_path, nonce, entries=0, rejected=0, state=None)

    conn = local_ledger.get_connection(ledger_path)
    conn.execute("DROP TRIGGER svp_abort_insert")
    conn.commit()
    conn.close()

    retry = _present(nonce, ledger_path)
    assert retry.verdict == "CLEAR" and retry.verified is True
    _assert_counts(tmp, ledger_path, nonce, entries=1, rejected=0, state="committed")

    replay = _present(nonce, ledger_path)
    assert replay.verdict == "EXCLUDED" and replay.verified is False
    _assert_counts(tmp, ledger_path, nonce, entries=1, rejected=1, state="committed")


_CHILD = r"""
import os, sys, time
sys.path.insert(0, sys.argv[1])
os.chdir(sys.argv[2])
os.environ["SUMERAVERA_SECRET_KEY"] = "K" * 32
os.environ["SUMER_ALLOW_LEGACY_SIG"] = "0"
import local_ledger
import sumeravera_core as core
mode, nonce, ledger_path = sys.argv[3], sys.argv[4], sys.argv[5]
ts = time.time()
assert core.claim_nonce(nonce, ts) is True
if mode == "claim_append":
    conn = local_ledger.get_connection(ledger_path)
    core._record_verified_ingress(conn, nonce, ts, None)
    conn.close()
# Hard death: no cleanup, no commit_nonce_claim, no ack.
os._exit(0)
"""


def _run_child(tmp, mode, nonce, ledger_path):
    proc = subprocess.run(
        [sys.executable, "-c", _CHILD, ROOT, tmp, mode, nonce, ledger_path],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)


def test_5a_restart_after_child_dies_post_claim():
    tmp = _fresh_tmp("svp_restart_claim_")
    ledger_path = _init_ledger(tmp)
    nonce = "nc-restart-after-claim"

    _run_child(tmp, "claim_only", nonce, ledger_path)
    # On-disk state alone, read by the restarted process.
    _assert_counts(tmp, ledger_path, nonce, entries=0, rejected=0, state="claimed")

    again = _present(nonce, ledger_path)
    assert again.verdict == "EXCLUDED" and again.verified is False
    _assert_counts(tmp, ledger_path, nonce, entries=0, rejected=1, state="claimed")


def test_5b_restart_after_child_dies_post_append():
    tmp = _fresh_tmp("svp_restart_append_")
    ledger_path = _init_ledger(tmp)
    nonce = "nc-restart-after-append"

    _run_child(tmp, "claim_append", nonce, ledger_path)
    _assert_counts(tmp, ledger_path, nonce, entries=1, rejected=0, state="claimed")

    again = _present(nonce, ledger_path)
    assert again.verdict == "EXCLUDED" and again.verified is False
    assert again.ledger_seq is None
    _assert_counts(tmp, ledger_path, nonce, entries=1, rejected=1, state="claimed")


TESTS = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]


if __name__ == "__main__":
    failures = 0
    for fn in TESTS:
        try:
            fn()
            print(f"PASS {fn.__name__}")
        except Exception as e:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"FAIL {fn.__name__}: {e!r}")
    print(f"{len(TESTS) - failures}/{len(TESTS)} passed")
    sys.exit(1 if failures else 0)
