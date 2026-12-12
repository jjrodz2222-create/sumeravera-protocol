#!/usr/bin/env python3
"""Durable payment identity + read-only receipt contract (2026-12-12).

DOT/DI grounds closed here:
  1. Payment identity outlives the 300s nonce cache. After the
     cache prunes, an aged committed identity retrieves its
     original receipt (same packet) or rejects a different packet;
     an aged claimed-unknown identity holds REVIEW
     reconciliation_required. An older/uncertain identity never
     re-authorizes as new. The ledger itself carries payment_id
     under a UNIQUE index: a second committed entry for one
     payment ID is impossible at the storage layer.
  2. Read-only receipt contract: instruction="authorize_once" only
     on the original CLEAR; a retrieved receipt carries
     instruction="none_retrieval" (evidence, not a new payment
     instruction); non-CLEAR carries instruction="none".
     Processor behavior is unverified; these tests stop at the
     ledger.

Run from the repo root:  python3 tests/test_durable_payment_identity.py
Also works under pytest (each test_* function is independent).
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

_TMP = tempfile.mkdtemp(prefix="svp_durable_identity_test_")
os.chdir(_TMP)

os.environ["SUMERAVERA_SECRET_KEY"] = "K" * 32
os.environ.pop("SUMER_SECRET_ZERO_DRIFT", None)
os.environ["SUMER_ALLOW_LEGACY_SIG"] = "0"
os.environ["SUMERAVERA_LEDGER_DB"] = os.path.join(_TMP, "ledger.db")

import local_ledger
import sumeravera_core as core
from sumeravera_core import screen_ingress_packet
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


def _present(nonce, ledger_path, ts=None, payload=PAYLOAD):
    ts = time.time() if ts is None else ts

    def go():
        conn = local_ledger.get_connection(ledger_path)
        try:
            return screen_ingress_packet(
                payload, _sig(nonce, ts, payload), nonce, ts,
                ledger_conn=conn, watchlist=DISABLED,
            )
        finally:
            conn.close()

    return _in_thread(go)


def _age_cache_row(tmp, nonce):
    """Age the nonce-cache row past the 300s prune window
    (equivalent to waiting it out). The permanent identity record
    is untouched."""
    check = sqlite3.connect(os.path.join(tmp, "nonce_cache.db"))
    check.execute(
        "UPDATE seen_nonces SET timestamp = ? WHERE nonce = ?",
        (time.time() - core.NONCE_EXPIRY_SECONDS - 1, nonce),
    )
    check.commit()
    check.close()


def _entries(ledger_path, nonce):
    conn = local_ledger.get_connection(ledger_path)
    try:
        rows = conn.execute("SELECT payload FROM state_ledger").fetchall()
        chain_ok = local_ledger.verify_chain_integrity(conn) is True
    finally:
        conn.close()
    n = sum(1 for (p,) in rows if json.loads(p).get("nonce") == nonce)
    return n, chain_ok


def test_1_aged_committed_identity_retrieves_original_receipt():
    tmp = _fresh_tmp("svp_durable_aged_commit_")
    ledger_path = _init_ledger(tmp)
    nonce = "nc-durable-aged-commit"
    ts = time.time()
    first = _present(nonce, ledger_path, ts=ts)
    assert first.verdict == "CLEAR" and not first.retrieved
    assert first.instruction == "authorize_once"

    _age_cache_row(tmp, nonce)

    # Cache pruned on lookup; permanent identity + ledger entry
    # still answer: original receipt, no second entry/authorization.
    aged = _present(nonce, ledger_path, ts=ts)
    assert aged.verdict == "CLEAR" and aged.retrieved is True
    assert aged.reason == "idempotent_retrieval"
    assert aged.ledger_seq == first.ledger_seq
    assert aged.ledger_hash == first.ledger_hash
    assert aged.payment_id == nonce
    assert aged.instruction == "none_retrieval"
    assert _entries(ledger_path, nonce) == (1, True)


def test_2_aged_mismatch_rejected_no_receipt():
    tmp = _fresh_tmp("svp_durable_aged_mismatch_")
    ledger_path = _init_ledger(tmp)
    nonce = "nc-durable-aged-mismatch"
    ts = time.time()
    first = _present(nonce, ledger_path, ts=ts)
    assert first.verdict == "CLEAR"

    _age_cache_row(tmp, nonce)

    other = b'{"action": "different_payment"}'
    attack = _present(nonce, ledger_path, ts=ts, payload=other)
    assert attack.verdict == "EXCLUDED"
    assert attack.reason == "replay_payload_mismatch"
    assert attack.verified is False and attack.ledger_seq is None
    assert attack.instruction == "none"
    assert _entries(ledger_path, nonce) == (1, True)


def test_3_aged_claimed_unknown_holds_never_reauthorizes():
    tmp = _fresh_tmp("svp_durable_aged_claimed_")
    ledger_path = _init_ledger(tmp)
    nonce = "nc-durable-aged-claimed"
    ts = time.time()
    binding = core._payload_binding(PAYLOAD, nonce, ts, None)
    # Crash after claim, before append: identity claimed, outcome
    # unknown, no ledger entry.
    assert _in_thread(lambda: core.claim_nonce(nonce, ts, binding)) is True

    _age_cache_row(tmp, nonce)

    for _ in range(2):
        aged = _present(nonce, ledger_path, ts=ts)
        assert aged.verdict == "REVIEW"
        assert aged.reason == "reconciliation_required"
        assert aged.verified is False and aged.ledger_seq is None
        assert aged.instruction == "none"
    assert _entries(ledger_path, nonce) == (0, True)


def test_4_ledger_unique_payment_id_constraint():
    tmp = _fresh_tmp("svp_durable_unique_")
    ledger_path = _init_ledger(tmp)
    conn = local_ledger.get_connection(ledger_path)
    try:
        seq, _h = local_ledger.append_state_entry(conn, {
            "event": "ingress_verified", "nonce": "nc-unique-1",
            "timestamp": time.time(), "device_id": None,
            "payload_hash": "a" * 64,
        })
        assert seq == 1
        # Second committed entry for the same payment ID: the
        # storage layer itself refuses.
        try:
            local_ledger.append_state_entry(conn, {
                "event": "ingress_verified", "nonce": "nc-unique-1",
                "timestamp": time.time(), "device_id": None,
                "payload_hash": "a" * 64,
            })
            raise AssertionError("expected IntegrityError")
        except sqlite3.IntegrityError as e:
            assert "payment_id" in str(e)
        # A different payment ID appends fine.
        seq2, _h2 = local_ledger.append_state_entry(conn, {
            "event": "ingress_verified", "nonce": "nc-unique-2",
            "timestamp": time.time(), "device_id": None,
            "payload_hash": "b" * 64,
        })
        assert seq2 == 2
        # Non-payment entries (payment_id NULL) are unaffected,
        # including repeated nonces on other event types.
        for _ in range(2):
            local_ledger.append_state_entry(conn, {
                "event": "gate1_ingress", "nonce": "nc-unique-1",
                "tier": "STABLE",
            })
        assert local_ledger.verify_chain_integrity(conn) is True
    finally:
        conn.close()


def test_5_legacy_ledger_migration_backfills_and_enforces():
    tmp = _fresh_tmp("svp_durable_migration_")
    path = os.path.join(tmp, "ledger.db")
    # Pre-2026-12-12 schema: no payment_id column.
    raw = sqlite3.connect(path)
    raw.execute("""
        CREATE TABLE state_ledger (
            sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            payload TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL UNIQUE
        )""")
    payload = json.dumps({
        "event": "ingress_verified", "nonce": "nc-legacy-1",
        "timestamp": 1.0, "device_id": None, "payload_hash": "c" * 64,
    }, sort_keys=True)
    entry_hash = local_ledger.compute_hash(1, 1.0, payload, "0" * 64)
    raw.execute(
        "INSERT INTO state_ledger VALUES (1, 1.0, ?, ?, ?)",
        (payload, "0" * 64, entry_hash))
    raw.commit()
    raw.close()

    conn = local_ledger.get_connection(path)
    try:
        local_ledger.initialize_ledger(conn)  # migration + backfill
        row = conn.execute(
            "SELECT payment_id FROM state_ledger WHERE sequence_id = 1"
        ).fetchone()
        assert row == ("nc-legacy-1",), row
        idx = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'index' "
            "AND name = 'idx_state_ledger_payment_id_unique'"
        ).fetchone()
        assert idx is not None and "UNIQUE" in idx[0].upper()
        # History is covered: re-appending the legacy payment ID
        # is refused at the storage layer.
        try:
            local_ledger.append_state_entry(conn, {
                "event": "ingress_verified", "nonce": "nc-legacy-1",
                "timestamp": time.time(), "device_id": None,
                "payload_hash": "c" * 64,
            })
            raise AssertionError("expected IntegrityError")
        except sqlite3.IntegrityError:
            pass
        assert local_ledger.verify_chain_integrity(conn) is True
    finally:
        conn.close()


def test_6_instruction_contract_original_vs_retrieved_vs_held():
    tmp = _fresh_tmp("svp_durable_instruction_")
    ledger_path = _init_ledger(tmp)
    nonce = "nc-durable-instruction"
    ts = time.time()
    first = _present(nonce, ledger_path, ts=ts)
    assert first.instruction == "authorize_once" and not first.retrieved
    retry = _present(nonce, ledger_path, ts=ts)
    assert retry.retrieved is True
    assert retry.instruction == "none_retrieval"
    # Held verdict: no instruction.
    held_nonce = "nc-durable-instruction-held"
    binding = core._payload_binding(PAYLOAD, held_nonce, ts, None)
    assert _in_thread(
        lambda: core.claim_nonce(held_nonce, ts, binding)) is True
    held = _present(held_nonce, ledger_path, ts=ts)
    assert held.verdict == "REVIEW" and held.instruction == "none"


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_") and callable(v)]


if __name__ == "__main__":
    for fn in TESTS:
        fn()
        print(f"PASS {fn.__name__}")
    print(f"{len(TESTS)}/{len(TESTS)} durable-identity tests passed")
