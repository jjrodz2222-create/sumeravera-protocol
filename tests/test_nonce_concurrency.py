#!/usr/bin/env python3
"""Deterministic same-nonce concurrency regression (2026-12-11).

Run from the repo root:  python3 tests/test_nonce_concurrency.py
Also works under pytest (each test_* function is independent).

Uses a throwaway 32-byte test key only. Each test runs inside its own
temporary directory, and every verification runs in a fresh thread so
the per-thread nonce-store connection opens in that directory (the
nonce store is cwd-relative; see tests/test_concurrency.py).

Proves the release criterion for the atomic nonce claim: N barrier-
synchronized presentations of the identical packet produce exactly
one accepted authorization (CLEAR/verified), exactly one committed
verification ledger entry for that nonce, and N-1 rejected duplicate
attempts recorded in the separate rejected_attempts audit -- never
as ledger entries. Also proves ledger-failure atomicity (a failed
append releases the claim; the same packet then verifies, with
exactly one ledger entry total) and the seen_nonces state-column
migration for stores created before claim/commit existed.
"""
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_TMP = tempfile.mkdtemp(prefix="svp_nonce_concurrency_test_")
os.chdir(_TMP)

os.environ["SUMERAVERA_SECRET_KEY"] = "K" * 32
os.environ.pop("SUMER_SECRET_ZERO_DRIFT", None)
os.environ["SUMER_ALLOW_LEGACY_SIG"] = "0"
os.environ["SUMERAVERA_LEDGER_DB"] = os.path.join(_TMP, "ledger.db")

import local_ledger
from sumeravera_core import LedgerError, screen_ingress_packet
from watchlist import Watchlist

KEY = b"K" * 32
PAYLOAD = b'{"action": "state_update"}'
DISABLED = Watchlist.disabled()


def _sig(nonce, ts, payload=PAYLOAD):
    msg = f"{nonce}:{int(ts)}:".encode("utf-8") + payload
    return hmac.new(KEY, msg, hashlib.sha256).hexdigest()


def _now():
    return time.time()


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


def _ledger_entries_for_nonce(path, nonce):
    conn = local_ledger.get_connection(path)
    try:
        rows = conn.execute("SELECT payload FROM state_ledger").fetchall()
        assert local_ledger.verify_chain_integrity(conn) is True
    finally:
        conn.close()
    return sum(1 for (payload,) in rows if json.loads(payload)["nonce"] == nonce)


def _nonce_store(tmp):
    return sqlite3.connect(os.path.join(tmp, "nonce_cache.db"))


def _rejected_count(tmp, nonce):
    check = _nonce_store(tmp)
    try:
        return check.execute(
            "SELECT COUNT(*) FROM rejected_attempts WHERE nonce = ?", (nonce,)
        ).fetchone()[0]
    finally:
        check.close()


def _nonce_state(tmp, nonce):
    check = _nonce_store(tmp)
    try:
        row = check.execute(
            "SELECT state FROM seen_nonces WHERE nonce = ?", (nonce,)
        ).fetchone()
        return row[0] if row else None
    finally:
        check.close()


def _present(nonce, ts, ledger_path):
    """Present the packet once, in a fresh thread, with its own ledger
    connection. Returns the ScreeningResult."""
    outcome = []

    def worker():
        conn = local_ledger.get_connection(ledger_path)
        try:
            outcome.append(
                screen_ingress_packet(
                    PAYLOAD, _sig(nonce, ts), nonce, ts,
                    ledger_conn=conn, watchlist=DISABLED,
                )
            )
        finally:
            conn.close()

    t = threading.Thread(target=worker)
    t.start()
    t.join()
    assert len(outcome) == 1
    return outcome[0]


def test_concurrent_same_nonce_exactly_one_authorization_one_entry():
    tmp = _fresh_tmp("svp_same_nonce_")
    ledger_path = _init_ledger(tmp)
    n_threads = 16
    nonce = "nc-same-nonce"
    ts = _now()
    sig = _sig(nonce, ts)
    results = [None] * n_threads
    errors = []
    barrier = threading.Barrier(n_threads, timeout=30)

    def worker(tid):
        conn = local_ledger.get_connection(ledger_path)
        try:
            barrier.wait(timeout=30)
            results[tid] = screen_ingress_packet(
                PAYLOAD, sig, nonce, ts,
                ledger_conn=conn, watchlist=DISABLED,
            )
        except Exception as e:  # noqa: BLE001 - collected, asserted below
            errors.append(e)
        finally:
            conn.close()

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors
    assert all(r is not None for r in results)

    # Contract change 2026-12-12 (idempotent retry): exactly one
    # ORIGINAL authorization; concurrent identical presentations
    # either hold REVIEW reconciliation_required (winner in flight)
    # or retrieve the original receipt (retrieved=True, same seq).
    originals = [r for r in results if r.verdict == "CLEAR" and not r.retrieved]
    assert len(originals) == 1, results
    assert originals[0].verified is True
    assert originals[0].ledger_seq is not None and originals[0].ledger_hash
    others = [r for r in results if r is not originals[0]]
    assert len(others) == n_threads - 1, results
    for r in others:
        assert (r.verdict == "REVIEW" and r.reason == "reconciliation_required"
                and r.verified is False and r.ledger_seq is None) or \
               (r.verdict == "CLEAR" and r.retrieved
                and r.reason == "idempotent_retrieval"
                and r.ledger_seq == originals[0].ledger_seq
                and r.ledger_hash == originals[0].ledger_hash), r
    # ...exactly one committed verification ledger entry for the nonce...
    assert _ledger_entries_for_nonce(ledger_path, nonce) == 1
    # ...and every rejected duplicate recorded in the separate audit.
    assert _rejected_count(tmp, nonce) == n_threads - 1
    assert _nonce_state(tmp, nonce) == "committed"

    # Sequential identical retry after success (lost ack): retrieves
    # the ORIGINAL receipt, still one entry, audit increments.
    replay = _present(nonce, ts, ledger_path)
    assert replay.verdict == "CLEAR" and replay.retrieved is True
    assert replay.reason == "idempotent_retrieval"
    assert replay.ledger_seq == originals[0].ledger_seq
    assert replay.ledger_hash == originals[0].ledger_hash
    assert replay.payment_id == nonce
    assert _ledger_entries_for_nonce(ledger_path, nonce) == 1
    assert _rejected_count(tmp, nonce) == n_threads


def test_ledger_failure_releases_claim_and_retry_verifies_once():
    tmp = _fresh_tmp("svp_claim_atomicity_")
    ledger_path = _init_ledger(tmp)

    for label, make_broken in (
        ("missing-table", lambda: sqlite3.connect(":memory:")),
        ("closed", lambda: _closed_conn()),
    ):
        nonce = f"nc-atomic-{label}"
        ts = _now()
        outcome = []

        def attempt_broken():
            try:
                screen_ingress_packet(
                    PAYLOAD, _sig(nonce, ts), nonce, ts,
                    ledger_conn=make_broken(), watchlist=DISABLED,
                )
                outcome.append(None)
            except LedgerError as e:
                outcome.append(e)

        t = threading.Thread(target=attempt_broken)
        t.start()
        t.join()
        # The append failure propagates as LedgerError (never a verdict)...
        assert len(outcome) == 1 and isinstance(outcome[0], LedgerError), outcome
        # ...the claim was released (no row blocks the nonce)...
        assert _nonce_state(tmp, nonce) is None
        # ...and no ledger entry was committed for it.
        assert _ledger_entries_for_nonce(ledger_path, nonce) == 0

        # Re-presentation with a working ledger verifies, exactly once.
        retry = _present(nonce, _now(), ledger_path)
        assert retry.verdict == "CLEAR" and retry.verified is True
        assert _ledger_entries_for_nonce(ledger_path, nonce) == 1
        assert _nonce_state(tmp, nonce) == "committed"


def _closed_conn():
    conn = sqlite3.connect(":memory:")
    conn.close()
    return conn


def test_seen_nonces_state_migration_for_old_store():
    tmp = _fresh_tmp("svp_nonce_migration_")
    ledger_path = _init_ledger(tmp)
    # A nonce store as created before claim/commit states existed.
    old = sqlite3.connect(os.path.join(tmp, "nonce_cache.db"))
    old.execute(
        "CREATE TABLE seen_nonces (nonce TEXT PRIMARY KEY, timestamp REAL)"
    )
    old.execute(
        "INSERT INTO seen_nonces (nonce, timestamp) VALUES (?, ?)",
        ("nc-old-row", _now()),
    )
    old.commit()
    old.close()

    # Legacy row: committed but no binding and no ledger entry to
    # retrieve from -> HOLD reconciliation, never fresh CLEAR
    # (contract change 2026-12-12).
    replay = _present("nc-old-row", _now(), ledger_path)
    assert replay.verdict == "REVIEW" and replay.reason == "reconciliation_required"
    assert _nonce_state(tmp, "nc-old-row") == "committed"
    assert _ledger_entries_for_nonce(ledger_path, "nc-old-row") == 0

    # And a fresh nonce still verifies through claim -> append -> commit.
    fresh = _present("nc-after-migration", _now(), ledger_path)
    assert fresh.verdict == "CLEAR" and fresh.verified is True
    assert _nonce_state(tmp, "nc-after-migration") == "committed"
    assert _ledger_entries_for_nonce(ledger_path, "nc-after-migration") == 1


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
