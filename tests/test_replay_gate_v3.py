#!/usr/bin/env python3
"""Replay gate v3 tests -- acceptance A1-A13 (A3'/A4'/A6' revised).

Every claim is an assertion. Covers: auth-before-allocation,
(client, nonce) identity, payload hash, durable PENDING before
handler, cap/quota, no unexpired eviction, replay-before-quota,
purge, FAILED burned, UNKNOWN tombstones past deadline surviving
retention expiry, reconcile(), operator resolution (allowlist +
evidence ref mandatory, append-only), evidence states (absence =
UNKNOWN; NOT_EXECUTED affirmative only, processor attestation
final-only), reserved unresolved bound fail-closed, receipt-only
retries, durable payment_id once, ingress wiring behind
SUMERAVERA_REPLAY_GATE_V3 (default off = old path + hold check;
simulated non-enforcing binary pauses), kill-between-commits.

A11 (Dec 14 branches separate, exact-head CI) is a process gate, not
unit-testable here; test_a11 pins the code-side part: flag default
off, v3-on-without-store fails closed instead of falling back.
A12's measured saturation rejection and stated storage bound are
asserted in test_a12.
"""
import hashlib
import json
import hmac
import os
import sqlite3
import subprocess
import sys
import threading
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ["SUMERAVERA_SECRET_KEY"] = "K" * 32
os.environ.pop("SUMER_SECRET_ZERO_DRIFT", None)
os.environ["SUMER_ALLOW_LEGACY_SIG"] = "0"

import gate1_ingress  # noqa: E402
import local_ledger  # noqa: E402
from replay_gate import (  # noqa: E402
    ESTIMATED_ROW_BYTES, Config, Decision, Evidence, ReplayGate,
    classify_evidence, sign,
)
from watchlist import Watchlist  # noqa: E402

KEY_A = b"key-a-0123456789abcdef0123456789"
KEY_B = b"key-b-0123456789abcdef0123456789"
OLD_KEY = b"K" * 32
T0 = 1_800_000_000.0
PAYLOAD = b'{"gate": 1}'


@pytest.fixture(autouse=True)
def _clean_replay_env(monkeypatch):
    for name in ("SUMERAVERA_REPLAY_GATE_V3", "SUMERAVERA_REPLAY_GATE_DB",
                 "SUMERAVERA_REPLAY_SIMULATE_NON_ENFORCING_BINARY",
                 "SUMERAVERA_REPLAY_CLIENT_KEYS_JSON",
                 "SUMERAVERA_REPLAY_OPERATORS",
                 "SUMERAVERA_AUTHORIZATION_PAUSE_FILE"):
        monkeypatch.delenv(name, raising=False)


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t


def make_gate(tmp_path, clock=None, name="gate.db", **overrides):
    clock = clock or Clock()
    config = Config(
        keys={"client-a": KEY_A, "client-b": KEY_B},
        db_path=str(tmp_path / name),
        operator_allowlist=("operator-1", "operator-2"),
        **overrides)
    return ReplayGate(config, clock=clock), clock


def req(gate, clock, client="client-a", nonce="nonce-00000001",
        payload=b"pay", ts=None, key=None, handler=None, payment_id=None):
    ts = clock.t if ts is None else ts
    key = key or (KEY_A if client == "client-a" else KEY_B)
    sig = sign(key, client, nonce, ts, payload)
    return gate.admit(client, nonce, ts, payload, sig, handler=handler,
                      payment_id=payment_id)


def reserve(gate, clock, client="client-a", nonce="nonce-00000001",
            payload=b"pay"):
    sig = sign(KEY_A if client == "client-a" else KEY_B,
               client, nonce, clock.t, payload)
    return gate.reserve(client, nonce, clock.t, payload, sig)


def make_unknown(gate, clock, nonce):
    result = reserve(gate, clock, nonce=nonce)
    assert result.decision is Decision.RESERVED, result
    clock.t += gate.config.handler_deadline_seconds + 1
    assert gate.state_of("client-a", nonce) == "UNKNOWN"
    return result


def old_sig(nonce, ts, payload=PAYLOAD):
    msg = f"{nonce}:{int(ts)}:".encode("utf-8") + payload
    return hmac.new(OLD_KEY, msg, hashlib.sha256).hexdigest()


def make_gate1(replay_gate=None, **kwargs):
    conn = local_ledger.get_connection(":memory:")
    local_ledger.initialize_ledger(conn)
    gate = gate1_ingress.Gate1(
        ledger_conn=conn, watchlist=Watchlist.disabled(),
        replay_gate=replay_gate, replay_client_id="client-a", **kwargs)
    return gate, conn


def ledger_count(conn):
    return conn.execute("SELECT COUNT(*) FROM state_ledger").fetchone()[0]


# -- prototype invariants carried into v3 -------------------------------

def test_auth_before_allocation_and_identity(tmp_path):
    gate, clock = make_gate(tmp_path)
    for i in range(200):
        bad = gate.admit("client-a", f"flood-{i:08d}", clock.t, b"x",
                         b"\x00" * 32)
        assert bad.decision is Decision.REJECT_AUTH
    assert gate.admit("mallory", "nonce-00000001", clock.t, b"x",
                      b"\x00" * 32).decision is Decision.REJECT_AUTH
    forged = req(gate, clock, key=KEY_B)  # B's key presented as A
    assert forged.decision is Decision.REJECT_AUTH
    assert gate.row_count() == 0  # bad auth consumes nothing

    runs = []
    r = req(gate, clock, handler=lambda: runs.append(1) or True)
    assert r.decision is Decision.ADMITTED and runs == [1]
    assert r.state == "COMMITTED_LOCAL" and r.payment_id
    assert r.instruction == "authorize_once"
    # Identity has no timestamp: replay at ts+1s and ts+1ms rejected.
    assert req(gate, clock, ts=clock.t + 1).decision is Decision.REJECT_REPLAY
    assert req(gate, clock, ts=clock.t + 0.001).decision \
        is Decision.REJECT_REPLAY
    mismatch = req(gate, clock, payload=b"different")
    assert mismatch.decision is Decision.REJECT_PAYLOAD_MISMATCH
    assert mismatch.payment_id == r.payment_id
    other = req(gate, clock, client="client-b")  # same nonce, other client
    assert other.decision is Decision.ADMITTED
    assert other.payment_id != r.payment_id
    assert runs == [1]


def test_replay_before_quota_and_skew_edges(tmp_path):
    gate, clock = make_gate(tmp_path, max_per_client=3)
    for i in range(3):
        assert req(gate, clock, nonce=f"quota-{i:08d}").decision \
            is Decision.ADMITTED
    assert req(gate, clock, nonce="quota-00000000").decision \
        is Decision.REJECT_REPLAY  # not QUOTA
    assert req(gate, clock, nonce="quota-00000099").decision \
        is Decision.REJECT_QUOTA
    assert req(gate, clock, client="client-b",
               nonce="quota-00000099").decision is Decision.ADMITTED

    gate2, clock2 = make_gate(tmp_path, name="skew.db")
    cases = [(-65.0, Decision.ADMITTED), (-65.001, Decision.REJECT_STALE),
             (5.0, Decision.ADMITTED), (5.001, Decision.REJECT_FUTURE)]
    for i, (delta, want) in enumerate(cases):
        r = req(gate2, clock2, nonce=f"skew-{i:08d}", ts=clock2.t + delta)
        assert r.decision is want, (delta, r)


def test_handler_failure_burned_and_race(tmp_path):
    gate, clock = make_gate(tmp_path)
    r = req(gate, clock, nonce="fail-000000001", handler=lambda: False)
    assert r.decision is Decision.HANDLER_FAILED_BURNED
    assert gate.state_of("client-a", "fail-000000001") == "FAILED"

    def boom():
        raise RuntimeError("handler exploded")
    assert req(gate, clock, nonce="fail-000000002",
               handler=boom).decision is Decision.HANDLER_FAILED_BURNED
    runs = []
    retry = req(gate, clock, nonce="fail-000000001",
                handler=lambda: runs.append(1) or True)
    assert retry.decision is Decision.REJECT_REPLAY and runs == []
    assert retry.instruction == "none" and retry.payment_id == r.payment_id

    gate2, clock2 = make_gate(tmp_path, name="race.db")
    results, handler_runs = [], []
    sig = sign(KEY_A, "client-a", "race-nonce-001", clock2.t, b"pay")

    def worker():
        def handler():
            handler_runs.append(1)
            time.sleep(0.05)
            return True
        results.append(gate2.admit(
            "client-a", "race-nonce-001", clock2.t, b"pay", sig,
            handler=handler).decision)
    threads = [threading.Thread(target=worker) for _ in range(32)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(Decision.ADMITTED) == 1
    assert len(handler_runs) == 1
    assert results.count(Decision.REJECT_IN_FLIGHT) \
        + results.count(Decision.REJECT_REPLAY) == 31


def test_dependency_failure_fail_closed(tmp_path):
    gate, clock = make_gate(tmp_path)
    gate._conn.close()  # storage loss mid-flight
    runs = []
    r = req(gate, clock, handler=lambda: runs.append(1) or True)
    assert r.decision is Decision.REJECT_DEPENDENCY and runs == []
    assert gate.reconcile("client-a", "nonce-00000001").state == "UNKNOWN"
    assert gate.unresolved_count() is None

    corrupt = tmp_path / "corrupt.db"
    corrupt.write_bytes(b"not a sqlite database" * 64)
    gate2 = ReplayGate(Config(keys={"client-a": KEY_A},
                              db_path=str(corrupt)), clock=Clock())
    assert req(gate2, Clock()).decision is Decision.REJECT_DEPENDENCY


def test_purge_on_stale_path_transitions_pending(tmp_path):
    gate, clock = make_gate(tmp_path)
    reserve(gate, clock, nonce="pending-000001")
    clock.t += gate.config.retention_seconds + 1  # past deadline + window
    stale = req(gate, clock, nonce="stale-00000001", ts=T0)
    assert stale.decision is Decision.REJECT_STALE
    # Purge ran on the stale authenticated path: PENDING -> UNKNOWN,
    # and the tombstone was NOT deleted.
    assert gate.state_of("client-a", "pending-000001") == "UNKNOWN"
    assert gate.row_count() == 1


# -- A1 / A2: UNKNOWN survives; only recorded resolution clears ---------

KILL_CHILD = '''
import os, signal, sys
sys.path.insert(0, sys.argv[3])
from replay_gate import Config, ReplayGate, sign
KEY = b"kill-test-key-0123456789abcdef"
NOW = 1800000000.0
db_path, kill_point = sys.argv[1], sys.argv[2]
def hook(point):
    if point == kill_point:
        os.kill(os.getpid(), signal.SIGKILL)
def handler():
    with open(db_path + ".handler-runs", "a") as fh:
        fh.write("run\\n"); fh.flush(); os.fsync(fh.fileno())
    return True
gate = ReplayGate(Config(keys={"client-a": KEY}, db_path=db_path,
                         operator_allowlist=("operator-1",)),
                  clock=lambda: NOW, fault_hook=hook)
payload = b"kill-test-payload"
sig = sign(KEY, "client-a", "kill-nonce-0001", NOW, payload)
print(gate.admit("client-a", "kill-nonce-0001", NOW, payload, sig,
                 handler=handler).decision.value)
'''


def test_a1_kill_between_commits_unknown_survives_expiry_restart(tmp_path):
    child = tmp_path / "kill_child.py"
    child.write_text(KILL_CHILD)
    key = b"kill-test-key-0123456789abcdef"
    for point, want_retry, want_runs in [
            ("before_pending_commit", Decision.ADMITTED, 1),
            ("after_pending_commit", Decision.REJECT_IN_FLIGHT, 0),
            ("after_handler", Decision.REJECT_IN_FLIGHT, 1)]:
        db = str(tmp_path / f"kill-{point}.db")
        proc = subprocess.run(
            [sys.executable, str(child), db, point, ROOT],
            capture_output=True, text=True)
        assert proc.returncode == -9, (point, proc.returncode, proc.stderr)
        runs_file = db + ".handler-runs"
        child_runs = (open(runs_file).read().count("run")
                      if os.path.exists(runs_file) else 0)
        clock = Clock()
        gate = ReplayGate(
            Config(keys={"client-a": key}, db_path=db,
                   operator_allowlist=("operator-1",)), clock=clock)
        retry_runs = []
        sig = sign(key, "client-a", "kill-nonce-0001", T0,
                   b"kill-test-payload")
        r = gate.admit("client-a", "kill-nonce-0001", T0,
                       b"kill-test-payload", sig,
                       handler=lambda: retry_runs.append(1) or True)
        assert r.decision is want_retry, (point, r)
        assert child_runs + len(retry_runs) == want_runs, point
        if point == "after_handler":
            # A1: past handler deadline AND retention expiry, across
            # restart, the tombstone survives as UNKNOWN.
            payment_id = r.payment_id
            gate.close()
            clock.t = T0 + 10_000  # >> deadline 60s, retention 300s
            gate = ReplayGate(
                Config(keys={"client-a": key}, db_path=db,
                       operator_allowlist=("operator-1",)), clock=clock)
            rec = gate.reconcile("client-a", "kill-nonce-0001")
            assert rec.state == "UNKNOWN"
            assert rec.payment_id == payment_id
            assert rec.instruction == "none"
            assert rec.reason == "reconciliation_required"
            sig2 = sign(key, "client-a", "kill-nonce-0001", clock.t,
                        b"kill-test-payload")
            held = gate.admit("client-a", "kill-nonce-0001", clock.t,
                              b"kill-test-payload", sig2,
                              handler=lambda: retry_runs.append(1) or True)
            assert held.decision is Decision.HELD_UNKNOWN
            assert child_runs + len(retry_runs) == 1  # never re-executed
            # Only the recorded resolution clears it.
            resolved = gate.resolve(
                "client-a", "kill-nonce-0001", "operator-1",
                "CONFIRM_COMMITTED_LOCAL", "ledger:seq-1", "row present",
                evidence=Evidence(ledger_row_present=True))
            assert resolved.state == "COMMITTED_LOCAL"
            sig3 = sign(key, "client-a", "kill-nonce-0001", clock.t,
                        b"kill-test-payload")
            retry = gate.admit("client-a", "kill-nonce-0001", clock.t,
                               b"kill-test-payload", sig3,
                               handler=lambda: retry_runs.append(1) or True)
            assert retry.decision is Decision.REJECT_REPLAY
            assert retry.instruction == "none_retrieval"
            assert retry.payment_id == payment_id
            assert child_runs + len(retry_runs) == 1
        gate.close()


def test_a2_expiry_and_evidence_alone_never_clear(tmp_path):
    gate, clock = make_gate(tmp_path)
    make_unknown(gate, clock, "unknown-000001")
    clock.t += 200 * 24 * 3600  # past retention and audit window
    gate.purge()
    assert gate.state_of("client-a", "unknown-000001") == "UNKNOWN"
    # Reconcile with evidence classifies but does not clear.
    rec = gate.reconcile("client-a", "unknown-000001",
                         evidence=Evidence(ledger_row_present=True))
    assert rec.state == "UNKNOWN"
    assert rec.evidence_state == "COMMITTED_LOCAL"
    assert gate.state_of("client-a", "unknown-000001") == "UNKNOWN"
    # Late handler completion does not clear either.
    late = gate.complete("client-a", "unknown-000001", ok=True)
    assert late.decision is Decision.HELD_UNKNOWN
    assert gate.state_of("client-a", "unknown-000001") == "UNKNOWN"
    # Recorded resolution does.
    gate.resolve("client-a", "unknown-000001", "operator-1",
                 "CONFIRM_COMMITTED_LOCAL", "ledger:seq-9", "verified",
                 evidence=Evidence(ledger_row_present=True))
    assert gate.state_of("client-a", "unknown-000001") == "COMMITTED_LOCAL"


# -- A3' / A4': rollback enforcement -------------------------------------

def test_a3_old_path_holds_pending_and_unknown(tmp_path):
    clock = Clock(time.time())
    store, _ = make_gate(tmp_path, clock=clock)
    pending = reserve(store, clock, nonce="pending-000001", payload=PAYLOAD)
    unknown = reserve(store, clock, nonce="unknown-000001", payload=PAYLOAD)
    ts_reserved = clock.t
    clock.t += store.config.handler_deadline_seconds + 1
    # Re-reserve a fresh PENDING after the advance; first is UNKNOWN now.
    # (pending-000001 also aged out, so use a new pending identity.)
    assert store.state_of("client-a", "unknown-000001") == "UNKNOWN"
    fresh_pending = reserve(store, clock, nonce="pending-000002",
                            payload=PAYLOAD)
    assert store.state_of("client-a", "pending-000002") == "PENDING"

    gate1, conn = make_gate1(replay_gate=store)  # flag off = old path
    for nonce, ts, want_state, want_payment in [
            ("unknown-000001", ts_reserved, "UNKNOWN", unknown.payment_id),
            ("pending-000002", clock.t, "PENDING", fresh_pending.payment_id)]:
        r = gate1.route(PAYLOAD, old_sig(nonce, ts), nonce, ts)
        assert r["tier"] == "REBALANCING" and r["status_code"] == 202, r
        assert r["action"] == "HELD_FOR_REVIEW"
        assert r["reason"] == "reconciliation_required"
        assert r["instruction"] == "none" and r["verdict"] == "REVIEW"
        assert r["replay_state"] == want_state
        assert r["payment_id"] == want_payment
    assert ledger_count(conn) == 0  # handler/ledger never ran for holds
    # Unauthenticated probe of a held nonce reveals nothing.
    probe = gate1.route(PAYLOAD, "00" * 32, "unknown-000001", ts_reserved)
    assert probe["tier"] == "QUARANTINE" and probe["payment_id"] is None
    # An unrelated new packet still proceeds on the enforcing old path.
    now = time.time()
    ok = gate1.route(PAYLOAD, old_sig("unrelated-0001", now),
                     "unrelated-0001", now)
    assert ok["tier"] == "STABLE" and ok["instruction"] == "authorize_once"
    assert ledger_count(conn) == 1
    conn.close()


def test_a4_non_enforcing_binary_pauses_until_queue_empty(tmp_path,
                                                          monkeypatch):
    clock = Clock(time.time())
    store, _ = make_gate(tmp_path, clock=clock)
    make_unknown(store, clock, "unknown-000001")
    gate1, conn = make_gate1(replay_gate=store,
                             simulate_non_enforcing_binary=True)
    now = time.time()
    paused = gate1.route(PAYLOAD, old_sig("unrelated-0001", now),
                         "unrelated-0001", now)
    assert paused["action"] == "HELD_FOR_REVIEW"
    assert paused["reason"] == "authorizations_paused_reconciliation"
    assert paused["instruction"] == "none"
    assert ledger_count(conn) == 0
    # Resolve the only unresolved record; the pause lifts.
    store.resolve("client-a", "unknown-000001", "operator-1",
                  "CONFIRM_NOT_EXECUTED", "handler-journal:abort-1",
                  "aborted before effect",
                  evidence=Evidence(affirmative_not_executed_record=True))
    now = time.time()
    ok = gate1.route(PAYLOAD, old_sig("unrelated-0001", now),
                     "unrelated-0001", now)
    assert ok["tier"] == "STABLE" and ledger_count(conn) == 1
    conn.close()

    # Same pause via the env flag (A4' simulation switch).
    clock2 = Clock(time.time())
    store2, _ = make_gate(tmp_path, clock=clock2, name="gate2.db")
    reserve(store2, clock2, nonce="pending-000001", payload=PAYLOAD)
    gate2, conn2 = make_gate1(replay_gate=store2)
    monkeypatch.setenv(
        "SUMERAVERA_REPLAY_SIMULATE_NON_ENFORCING_BINARY", "1")
    now = time.time()
    paused2 = gate2.route(PAYLOAD, old_sig("unrelated-0002", now),
                          "unrelated-0002", now)
    assert paused2["reason"] == "authorizations_paused_reconciliation"
    assert ledger_count(conn2) == 0
    conn2.close()


def test_rollback_control_actual_rollback_preflight(tmp_path, monkeypatch):
    """Actual rollback, not a new-code mode: a legacy binary stub
    that knows nothing of the hold store and would authorize/write
    its marker unconditionally. rollback_control preflight is the
    independent control that gates launching it."""
    import rollback_control
    clock = Clock(time.time())
    store, _ = make_gate(tmp_path, clock=clock)
    make_unknown(store, clock, "unknown-000001")
    db = str(tmp_path / "gate.db")
    marker = tmp_path / "legacy-authorized.marker"
    legacy = tmp_path / "legacy_binary.py"
    legacy.write_text(
        "import pathlib, sys\n"
        "pathlib.Path(sys.argv[1]).write_text('authorized')\n")
    cmd = [sys.executable, str(ROOT + "/rollback_control.py"),
           "preflight", "--db", db, "--operator", "operator-1",
           "--exec", sys.executable, str(legacy), str(marker)]

    # Unresolved UNKNOWN: preflight refuses, legacy never launches,
    # pause sentinel engaged.
    refused = subprocess.run(cmd, capture_output=True, text=True)
    assert refused.returncode == rollback_control.EXIT_REFUSED, refused
    refused_token = json.loads(refused.stdout)["handoff_token"]
    assert not marker.exists()
    sentinel = rollback_control.default_sentinel(db)
    assert os.path.exists(sentinel)

    # The sentinel pauses the CURRENT binary in every mode: flag
    # off (old path) and v3 on, no simulation switch involved.
    gate1, conn = make_gate1(replay_gate=store)
    now = time.time()
    paused = gate1.route(PAYLOAD, old_sig("unrelated-0001", now),
                         "unrelated-0001", now)
    assert paused["reason"] == "authorizations_paused_rollback_control"
    assert paused["instruction"] == "none" and ledger_count(conn) == 0
    monkeypatch.setenv("SUMERAVERA_REPLAY_GATE_V3", "1")
    v3_sig = sign(KEY_A, "client-a", "unrelated-0002", now, PAYLOAD).hex()
    paused_v3 = gate1.route(PAYLOAD, v3_sig, "unrelated-0002", now)
    assert paused_v3["reason"] == "authorizations_paused_rollback_control"
    assert ledger_count(conn) == 0
    monkeypatch.delenv("SUMERAVERA_REPLAY_GATE_V3")
    conn.close()

    # Release is refused while the hold is unresolved.
    assert rollback_control.release_pause(db, "operator-1", handoff_confirmed=True, handoff_token=refused_token)["released"] \
        is False
    assert os.path.exists(sentinel)

    # Resolve the queue; release succeeds; preflight now authorizes
    # and the legacy binary actually launches.
    store.resolve("client-a", "unknown-000001", "operator-1",
                  "CONFIRM_NOT_EXECUTED", "handler-journal:abort-1",
                  "aborted before effect",
                  evidence=Evidence(affirmative_not_executed_record=True))
    assert rollback_control.release_pause(db, "operator-1", handoff_confirmed=True, handoff_token=refused_token)["released"] \
        is True
    assert not os.path.exists(sentinel)
    allowed = subprocess.run(cmd, capture_output=True, text=True)
    assert allowed.returncode == 0, allowed
    assert marker.read_text() == "authorized"

    # Missing/corrupt store fails closed: refused, pause engaged.
    missing = rollback_control.preflight(
        str(tmp_path / "nope.db"), "operator-1")
    assert missing["authorized"] is False
    assert missing["reason"] == "store_unavailable"
    assert os.path.exists(str(tmp_path / "nope.db")
                           + ".authorizations-paused")
    # Audit log recorded the decisions with attribution.
    log = open(sentinel + ".log").read()
    assert "rollback_refused" in log and "rollback_authorized" in log
    assert "operator-1" in log



def test_rollback_admission_fencing_race_closed(tmp_path):
    """DI exact-head finding: preflight must fence admissions BEFORE
    checking the queue and hold the fence through launch -- no
    admission window between queue-empty check and binary launch,
    in-flight admissions drain, release only verifiably empty."""
    import rollback_control
    clock = Clock(time.time())
    store, _ = make_gate(tmp_path, clock=clock)
    db = str(tmp_path / "gate.db")

    # 1. Empty queue: preflight authorizes AND leaves fence engaged.
    ok = rollback_control.preflight(db, "operator-1",
                                    drain_timeout_seconds=1.0)
    assert ok["authorized"] is True and ok["fence"]["engaged"] is True
    assert store.fence_engaged() is True

    # 2. Admission AFTER the fence (the old race window): held, no
    # allocation, handler never runs -- v3 reserve and old path.
    ran = []
    now = time.time()
    held = req(store, clock, nonce="fence-race-001", ts=now,
               handler=lambda: ran.append(1))
    assert held.decision is Decision.REJECT_DEPENDENCY, held
    assert held.reason == "authorizations_paused_admission_fence"
    assert held.instruction == "none" and ran == []
    assert store.state_of("client-a", "fence-race-001") is None
    gate1, conn = make_gate1(replay_gate=store)
    old = gate1.route(PAYLOAD, old_sig("fence-race-002", now),
                      "fence-race-002", now)
    assert old["instruction"] == "none" and ledger_count(conn) == 0
    assert old["reason"] in (
        "authorizations_paused_rollback_control",
        "authorizations_paused_admission_fence")
    conn.close()

    # 3. Release only verifiably empty; then admissions flow again.
    assert rollback_control.release_pause(db, "operator-1", handoff_confirmed=True, handoff_token=ok["handoff_token"])["released"] \
        is True
    assert store.fence_engaged() is False
    admitted = req(store, clock, nonce="fence-race-001", ts=time.time())
    assert admitted.decision is Decision.ADMITTED, admitted

    # 4. In-flight old-path admission drains: preflight refuses on
    # drain timeout while registered, fence stays engaged, and
    # release is refused until it ends.
    assert store.begin_external_admission() is True
    refused = rollback_control.preflight(db, "operator-1",
                                         drain_timeout_seconds=0.2)
    assert refused["authorized"] is False
    assert refused["reason"] == "drain_timeout"
    assert refused["fence"]["in_flight"] == 1
    assert rollback_control.release_pause(db, "operator-1", handoff_confirmed=True, handoff_token=refused["handoff_token"])["released"] \
        is False
    # New admissions are fenced while the in-flight one drains.
    assert store.begin_external_admission() is False
    store.end_external_admission()
    assert rollback_control.release_pause(db, "operator-1", handoff_confirmed=True, handoff_token=refused["handoff_token"])["released"] \
        is True

    # 5. PENDING reservation drains the same way: preflight waits/
    # refuses, never authorizes over it; completion + release, then
    # preflight authorizes under the fence.
    clock.t = time.time()
    reserved = reserve(store, clock, nonce="fence-pend-001")
    assert reserved.decision is Decision.RESERVED, reserved
    refused2 = rollback_control.preflight(db, "operator-1",
                                          drain_timeout_seconds=0.2)
    assert refused2["authorized"] is False
    assert refused2["reason"] == "drain_timeout"
    assert refused2["fence"]["pending"] == 1
    store.complete("client-a", "fence-pend-001", ok=True)
    assert rollback_control.release_pause(db, "operator-1", handoff_confirmed=True, handoff_token=refused2["handoff_token"])["released"] \
        is True
    ok2 = rollback_control.preflight(db, "operator-1",
                                     drain_timeout_seconds=1.0)
    assert ok2["authorized"] is True and store.fence_engaged() is True
    assert rollback_control.release_pause(db, "operator-1", handoff_confirmed=True, handoff_token=ok2["handoff_token"])["released"] \
        is True

    # 6. Concurrent admissions racing the fence: every admission
    # either committed before the fence (counted) or was held by
    # it -- none admitted after preflight authorized.
    results = []
    def admit_many(n):
        for i in range(20):
            r = req(store, clock, nonce=f"race-{n}-{i:04d}",
                    ts=time.time())
            results.append(r)
    threads = [threading.Thread(target=admit_many, args=(n,))
               for n in range(4)]
    for th in threads:
        th.start()
    raced = rollback_control.preflight(db, "operator-1",
                                        drain_timeout_seconds=5.0)
    for th in threads:
        th.join()
    if raced["authorized"]:
        # Fence held from authorization on: a fresh admission now
        # must be held, proving no post-authorization window.
        after = req(store, clock, nonce="race-after-001",
                    ts=time.time())
        assert after.decision is Decision.REJECT_DEPENDENCY, after
        assert store.state_of("client-a", "race-after-001") is None
    # Whatever admitted did so as durable records; unresolved is
    # exactly the PENDING/UNKNOWN the fence accounting reports.
    state = rollback_control.fence_state(db)
    assert state["pending"] + state["unknown"] == \
        (store.unresolved_count() or 0)
    rollback_control.release_pause(db, "operator-1", handoff_confirmed=True, handoff_token=raced["handoff_token"])


def test_rollback_fence_confirmation_and_handoff_verification(
        tmp_path, monkeypatch):
    """DI Dec 16: launch check must explicitly confirm the block
    is active, and release must verify handoff complete before
    lifting it. An empty queue alone proves neither."""
    import rollback_control
    clock = Clock(time.time())
    store, _ = make_gate(tmp_path, clock=clock)
    db = str(tmp_path / "gate.db")
    sentinel = rollback_control.default_sentinel(db)

    # 1. Empty queue + fence engaged: preflight authorizes only
    # with explicit read-back confirmation of the active block.
    ok = rollback_control.preflight(db, "operator-1",
                                    drain_timeout_seconds=1.0)
    assert ok["authorized"] is True
    assert ok["fence_confirmed"] is True
    conf = rollback_control.confirm_fence_active(db, sentinel)
    assert conf["confirmed"] is True
    assert conf["fence_row_engaged"] is True
    assert conf["sentinel_present"] is True

    # 2. Release without handoff verification refuses even though
    # the queue is empty; fence and sentinel stay up.
    refused = rollback_control.release_pause(db, "operator-1")
    assert refused["released"] is False
    assert refused["reason"] == "handoff_not_verified"
    assert store.fence_engaged() is True
    assert os.path.exists(sentinel)
    # Operator attestation verifies the handoff; release succeeds.
    attested = rollback_control.release_pause(
        db, "operator-1", handoff_confirmed=True,
        handoff_token=ok["handoff_token"])
    assert attested["released"] is True
    assert attested["handoff"]["via"] == "operator_attestation"
    assert store.fence_engaged() is False

    # 3. Empty queue but block NOT active (fence engage silently
    # failed): preflight refuses fence_not_confirmed, never
    # authorizes launch on emptiness alone.
    monkeypatch.setattr(rollback_control, "engage_fence",
                        lambda *a, **k: False)
    unconfirmed = rollback_control.preflight(
        db, "operator-1", drain_timeout_seconds=1.0)
    assert unconfirmed["authorized"] is False
    assert unconfirmed["reason"] == "fence_not_confirmed"
    assert unconfirmed["fence_confirmed"] is False
    monkeypatch.undo()
    # Sentinel alone (no fence row engaged) does not confirm.
    assert rollback_control.confirm_fence_active(
        db, sentinel)["confirmed"] is False
    assert rollback_control.release_pause(
        db, "operator-1", handoff_confirmed=True)["released"] is True

    # 4. preflight --exec writes a handoff record on exit 0;
    # release then verifies via the record, no attestation flag,
    # and the record is consumed (cannot re-authorize later).
    rc = rollback_control.main(
        ["preflight", "--db", db, "--operator", "operator-1",
         "--exec", sys.executable, "-c", "pass"])
    assert rc == 0
    record = rollback_control.default_handoff_record(sentinel)
    assert os.path.exists(record)
    via_record = rollback_control.release_pause(db, "operator-1")
    assert via_record["released"] is True
    assert via_record["handoff"]["via"] == "handoff_record"
    assert not os.path.exists(record)
    again = rollback_control.preflight(db, "operator-1",
                                       drain_timeout_seconds=1.0)
    assert rollback_control.release_pause(db, "operator-1")[
        "reason"] == "handoff_not_verified"
    assert rollback_control.release_pause(
        db, "operator-1", handoff_confirmed=True,
        handoff_token=again["handoff_token"])["released"] is True

    # 5. Failed launch (exit != 0) records completed=False and
    # does NOT verify the handoff for release.
    rc = rollback_control.main(
        ["preflight", "--db", db, "--operator", "operator-1",
         "--exec", sys.executable, "-c", "raise SystemExit(7)"])
    assert rc == 7
    failed = rollback_control.release_pause(db, "operator-1")
    assert failed["released"] is False
    assert failed["reason"] == "handoff_not_verified"
    assert store.fence_engaged() is True
    assert rollback_control.release_pause(
        db, "operator-1", handoff_confirmed=True)["released"] is True


def test_rollback_handoff_ownership_and_failed_engagement(tmp_path):
    """DI Dec 16: engage_pause must not ignore a failed fence
    engagement, preflight must require engaged=True including
    through drain, and a concurrent release between authorization
    and launch must be refused without the exclusive handoff
    token."""
    import rollback_control
    clock = Clock(time.time())
    store, _ = make_gate(tmp_path, clock=clock)
    db = str(tmp_path / "gate.db")
    sentinel = rollback_control.default_sentinel(db)

    # 1. Failed engagement on a READABLE store: a trigger aborts
    # every fence UPDATE, so engage_fence returns False while the
    # table reads fine and the queue is empty. engage_pause must
    # report failure (not paused), and preflight must refuse
    # before drain/launch -- empty queue proves nothing.
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TRIGGER fence_write_block BEFORE UPDATE"
        " ON replay_admission_fence"
        " BEGIN SELECT RAISE(ABORT, 'fence write blocked'); END")
    conn.commit(); conn.close()
    engaged = rollback_control.engage_pause(db, "operator-1", "test")
    assert engaged["fence_engaged"] is False
    assert engaged["paused"] is False
    assert engaged["fence_confirmed"] is False
    refused = rollback_control.preflight(db, "operator-1",
                                         drain_timeout_seconds=1.0)
    assert refused["authorized"] is False
    assert refused["reason"] == "fence_not_confirmed"
    assert store.fence_engaged() is False
    conn = sqlite3.connect(db)
    conn.execute("DROP TRIGGER fence_write_block")
    conn.commit(); conn.close()
    # Sentinel from the failed engage releases cleanly (unowned).
    assert rollback_control.release_pause(
        db, "operator-1", handoff_confirmed=True)["released"] is True

    # 2. Exclusive ownership: preflight authorizes and owns the
    # fence. Concurrent releases -- no token, wrong token, many
    # threads at once, all with attestation -- are ALL refused
    # and the fence stays up through the launch window.
    ok = rollback_control.preflight(db, "operator-1",
                                    drain_timeout_seconds=1.0)
    assert ok["authorized"] is True
    token = ok["handoff_token"]
    assert token and token not in open(sentinel).read()
    for bad in (None, "wrong-token"):
        r = rollback_control.release_pause(
            db, "operator-2", handoff_confirmed=True,
            handoff_token=bad)
        assert r["released"] is False
        assert r["reason"] == "handoff_ownership_mismatch"
    results = []
    def concurrent_release():
        results.append(rollback_control.release_pause(
            db, "operator-2", handoff_confirmed=True))
    threads = [threading.Thread(target=concurrent_release)
               for _ in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert all(r["released"] is False for r in results)
    assert store.fence_engaged() is True
    assert os.path.exists(sentinel)
    # Admissions still held: no launch window opened.
    held = req(store, clock, nonce="own-race-001", ts=time.time())
    assert held.decision is Decision.REJECT_DEPENDENCY, held

    # 3. A second preflight cannot steal ownership; re-presenting
    # the owner's token resumes the same handoff.
    steal = rollback_control.preflight(db, "operator-2",
                                       drain_timeout_seconds=1.0)
    assert steal["authorized"] is False
    assert steal["reason"] == "handoff_already_owned"
    resumed = rollback_control.preflight(
        db, "operator-1", drain_timeout_seconds=1.0,
        handoff_token=token)
    assert resumed["authorized"] is True

    # 4. Only the token holder releases; afterwards ownership is
    # cleared and admissions flow again.
    done = rollback_control.release_pause(
        db, "operator-1", handoff_confirmed=True,
        handoff_token=token)
    assert done["released"] is True
    assert store.fence_engaged() is False
    assert rollback_control.fence_state(db)["owned"] is False
    admitted = req(store, clock, nonce="own-race-001",
                   ts=time.time())
    assert admitted.decision is Decision.ADMITTED, admitted


# -- A5 / A6' / A10: resolution authority, evidence, audit ---------------

def test_a5_resolution_authority(tmp_path):
    gate, clock = make_gate(tmp_path)
    make_unknown(gate, clock, "unknown-000001")
    ev = Evidence(ledger_row_present=True)
    with pytest.raises(PermissionError):  # not allowlisted
        gate.resolve("client-a", "unknown-000001", "mallory",
                     "CONFIRM_COMMITTED_LOCAL", "ledger:1", "x", evidence=ev)
    with pytest.raises(PermissionError):  # client self-resolution
        gate.resolve("client-a", "unknown-000001", "client-a",
                     "CONFIRM_COMMITTED_LOCAL", "ledger:1", "x", evidence=ev)
    with pytest.raises(ValueError):  # no evidence reference
        gate.resolve("client-a", "unknown-000001", "operator-1",
                     "CONFIRM_COMMITTED_LOCAL", "", "x", evidence=ev)
    with pytest.raises(ValueError):  # no reason
        gate.resolve("client-a", "unknown-000001", "operator-1",
                     "CONFIRM_COMMITTED_LOCAL", "ledger:1", "", evidence=ev)
    with pytest.raises(ValueError):  # attribution is not proof: no evidence
        gate.resolve("client-a", "unknown-000001", "operator-1",
                     "CONFIRM_COMMITTED_LOCAL", "ledger:1", "trust me")
    with pytest.raises(ValueError):  # evidence does not match claim
        gate.resolve("client-a", "unknown-000001", "operator-1",
                     "CONFIRM_EXECUTED_DOWNSTREAM", "ledger:1", "x",
                     evidence=ev)
    assert gate.state_of("client-a", "unknown-000001") == "UNKNOWN"
    assert gate.resolutions("client-a", "unknown-000001") == []


def test_a6_evidence_states_absence_is_unknown(tmp_path):
    cases = [
        (Evidence(), "UNKNOWN"),  # all absent
        (Evidence(ledger_row_present=False,
                  handler_journal_executed=False,
                  processor_receipt_present=False), "UNKNOWN"),
        (Evidence(evidence_unavailable=True), "UNKNOWN"),
        # A6 mixed evidence: a required source unavailable alongside
        # ANY disposition claim stays UNKNOWN -- the classifier
        # enforces the unavailability flag itself.
        (Evidence(evidence_unavailable=True,
                  ledger_row_present=True), "UNKNOWN"),
        (Evidence(evidence_unavailable=True,
                  processor_receipt_present=True), "UNKNOWN"),
        (Evidence(evidence_unavailable=True,
                  affirmative_not_executed_record=True), "UNKNOWN"),
        (Evidence(evidence_unavailable=True,
                  processor_attestation_no_payment_final=True), "UNKNOWN"),
        (Evidence(evidence_unavailable=True,
                  ledger_row_present=True,
                  processor_receipt_present=True), "UNKNOWN"),
        (Evidence(conflicting=True, ledger_row_present=True), "UNKNOWN"),
        (Evidence(ledger_row_present=True,
                   affirmative_not_executed_record=True), "UNKNOWN"),
        (Evidence(processor_receipt_present=True,
                   processor_attestation_no_payment_final=True), "UNKNOWN"),
        # Non-final attestation proves nothing yet.
        (Evidence(processor_attestation_no_payment_nonfinal=True), "UNKNOWN"),
        # Journal executed alone: outcome unknown, not committed.
        (Evidence(handler_journal_executed=True), "UNKNOWN"),
        # Ledger row alone: local commit ONLY, not downstream.
        (Evidence(ledger_row_present=True), "COMMITTED_LOCAL"),
        (Evidence(ledger_row_present=True,
                   handler_journal_executed=False), "COMMITTED_LOCAL"),
        (Evidence(processor_receipt_present=True), "EXECUTED_DOWNSTREAM"),
        (Evidence(affirmative_not_executed_record=True), "NOT_EXECUTED"),
        (Evidence(processor_attestation_no_payment_final=True),
         "NOT_EXECUTED"),
    ]
    for evidence, want in cases:
        assert classify_evidence(evidence) == want, evidence
    assert classify_evidence(None) == "UNKNOWN"

    # And through resolve(): absence cannot confirm NOT_EXECUTED.
    gate, clock = make_gate(tmp_path)
    make_unknown(gate, clock, "unknown-000001")
    with pytest.raises(ValueError):
        gate.resolve("client-a", "unknown-000001", "operator-1",
                     "CONFIRM_NOT_EXECUTED", "journal:empty", "no record",
                     evidence=Evidence(handler_journal_executed=False,
                                       ledger_row_present=False))
    assert gate.state_of("client-a", "unknown-000001") == "UNKNOWN"
    # Mixed evidence through resolve(): unavailable required source
    # defeats even an affirmative disposition claim.
    with pytest.raises(ValueError):
        gate.resolve("client-a", "unknown-000001", "operator-1",
                     "CONFIRM_NOT_EXECUTED", "attestation:final-7",
                     "final, but processor source unavailable",
                     evidence=Evidence(
                         evidence_unavailable=True,
                         processor_attestation_no_payment_final=True))
    with pytest.raises(ValueError):
        gate.resolve("client-a", "unknown-000001", "operator-1",
                     "CONFIRM_COMMITTED_LOCAL", "ledger:seq-1",
                     "row claimed, ledger source unavailable",
                     evidence=Evidence(evidence_unavailable=True,
                                       ledger_row_present=True))
    assert gate.state_of("client-a", "unknown-000001") == "UNKNOWN"
    resolved = gate.resolve(
        "client-a", "unknown-000001", "operator-1",
        "CONFIRM_NOT_EXECUTED", "processor-attestation:final-7",
        "final attestation, no such payment_id",
        evidence=Evidence(processor_attestation_no_payment_final=True))
    assert resolved.state == "NOT_EXECUTED"
    assert resolved.instruction == "none"


def test_a10_resolution_audit_append_only_supersede(tmp_path):
    gate, clock = make_gate(tmp_path)
    made = make_unknown(gate, clock, "unknown-000001")
    gate.resolve("client-a", "unknown-000001", "operator-1",
                 "CONFIRM_COMMITTED_LOCAL", "ledger:seq-3", "row present",
                 evidence=Evidence(ledger_row_present=True))
    gate.resolve("client-a", "unknown-000001", "operator-2",
                 "CONFIRM_EXECUTED_DOWNSTREAM", "processor:receipt-9",
                 "receipt references payment_id",
                 evidence=Evidence(processor_receipt_present=True,
                                   ledger_row_present=True))
    history = gate.resolutions("client-a", "unknown-000001")
    assert [(h["operator_id"], h["prev_state"], h["new_state"])
            for h in history] == [
        ("operator-1", "UNKNOWN", "COMMITTED_LOCAL"),
        ("operator-2", "COMMITTED_LOCAL", "EXECUTED_DOWNSTREAM")]
    assert all(h["evidence_ref"] and h["reason"] for h in history)
    assert all(h["payment_id"] == made.payment_id for h in history)
    # Append-only enforced at the storage layer, not just the API.
    raw = sqlite3.connect(str(tmp_path / "gate.db"))
    with pytest.raises(sqlite3.IntegrityError):
        raw.execute("UPDATE replay_resolutions SET reason='edited'")
    with pytest.raises(sqlite3.IntegrityError):
        raw.execute("DELETE FROM replay_resolutions")
    raw.close()
    assert len(gate.resolutions("client-a", "unknown-000001")) == 2


# -- A7 / A12 / A13: bounds ----------------------------------------------

def test_a7_tombstone_bound_fails_closed_no_eviction(tmp_path):
    gate, clock = make_gate(tmp_path, max_unknown_tombstones=2,
                            max_unresolved_entries=100)
    make_unknown(gate, clock, "unknown-000001")
    make_unknown(gate, clock, "unknown-000002")
    blocked = req(gate, clock, nonce="newcomer-00001")
    assert blocked.decision is Decision.REJECT_CAPACITY
    assert blocked.reason == "reconciliation_backlog"
    assert gate.row_count() == 2  # no tombstone evicted to make room
    assert gate.state_of("client-a", "unknown-000001") == "UNKNOWN"
    assert gate.state_of("client-a", "unknown-000002") == "UNKNOWN"
    # Retry of a held identity is held, not masked as capacity.
    assert req(gate, clock, nonce="unknown-000001").decision \
        is Decision.HELD_UNKNOWN


def test_a13_reserved_unresolved_bound(tmp_path):
    gate, clock = make_gate(tmp_path, max_unresolved_entries=2,
                            max_unknown_tombstones=100)
    reserve(gate, clock, nonce="pending-000001")
    reserve(gate, clock, nonce="pending-000002")
    blocked = req(gate, clock, nonce="newcomer-00001")
    assert blocked.decision is Decision.REJECT_CAPACITY
    assert blocked.reason == "reconciliation_backlog"
    assert gate.state_of("client-a", "pending-000001") == "PENDING"
    assert gate.state_of("client-a", "pending-000002") == "PENDING"
    # Completing one frees reserved capacity; holds were never dropped.
    gate.complete("client-a", "pending-000001", ok=True)
    assert req(gate, clock, nonce="newcomer-00001").decision \
        is Decision.ADMITTED


def test_a12_saturation_legit_rejection_and_storage_bound(tmp_path):
    gate, clock = make_gate(tmp_path, max_global_entries=10,
                            max_per_client=100)
    admitted = sum(
        req(gate, clock, client="client-a" if i % 2 else "client-b",
            nonce=f"sat-{i:08d}").decision is Decision.ADMITTED
        for i in range(10))
    legit = [req(gate, clock, nonce=f"legit-{i:08d}") for i in range(20)]
    legit_rejected = sum(r.decision is Decision.REJECT_CAPACITY
                         for r in legit)
    assert admitted == 10 and gate.row_count() == 10  # no eviction
    assert legit_rejected == 20  # measured: total while saturated
    # Stated worst-case tombstone storage at default reserved bound.
    default_gate, _ = make_gate(tmp_path, name="default.db")
    assert default_gate.worst_case_tombstone_bytes() \
        == default_gate.config.max_unresolved_entries * ESTIMATED_ROW_BYTES
    assert default_gate.worst_case_tombstone_bytes() == 512_000


# -- A8 / A9: receipt-only retries, cross-path identity -------------------

def test_a8_retry_receipt_only_each_state(tmp_path):
    gate, clock = make_gate(tmp_path)
    runs = []

    def handler():
        runs.append(1)
        return True

    committed = req(gate, clock, nonce="committed-0001", handler=handler)
    failed = req(gate, clock, nonce="failed-0000001",
                 handler=lambda: False)
    unknown = make_unknown(gate, clock, "unknown-000001")
    not_exec = make_unknown(gate, clock, "notexec-000001")
    gate.resolve("client-a", "notexec-000001", "operator-1",
                 "CONFIRM_NOT_EXECUTED", "journal:abort-2", "aborted",
                 evidence=Evidence(affirmative_not_executed_record=True))
    executed = make_unknown(gate, clock, "executed-00001")
    gate.resolve("client-a", "executed-00001", "operator-1",
                 "CONFIRM_EXECUTED_DOWNSTREAM", "processor:receipt-1",
                 "receipt", evidence=Evidence(
                     processor_receipt_present=True))

    expectations = [
        ("committed-0001", committed.payment_id, "COMMITTED_LOCAL",
         "none_retrieval"),
        ("failed-0000001", failed.payment_id, "FAILED", "none"),
        ("unknown-000001", unknown.payment_id, "UNKNOWN", "none"),
        ("notexec-000001", not_exec.payment_id, "NOT_EXECUTED", "none"),
        ("executed-00001", executed.payment_id, "EXECUTED_DOWNSTREAM",
         "none_retrieval"),
    ]
    for nonce, payment_id, state, instruction in expectations:
        retry = req(gate, clock, nonce=nonce, handler=handler)
        assert retry.state == state, (nonce, retry)
        assert retry.payment_id == payment_id, nonce
        assert retry.instruction == instruction, nonce
        assert retry.decision is not Decision.ADMITTED, nonce
    assert runs == [1]  # handler total fixed across every retry


def test_a9_cross_path_payment_identity_both_directions(tmp_path,
                                                         monkeypatch):
    # v3 first, old-path retry.
    clock = Clock(time.time())
    store, _ = make_gate(tmp_path, clock=clock)
    gate1, conn = make_gate1(replay_gate=store)
    ts = clock.t
    nonce = "crosspath-0001"
    monkeypatch.setenv("SUMERAVERA_REPLAY_GATE_V3", "1")
    sig = sign(KEY_A, "client-a", nonce, ts, PAYLOAD).hex()
    first = gate1.route(PAYLOAD, sig, nonce, ts)
    assert first["tier"] == "STABLE" and first["verdict"] == "CLEAR"
    assert first["instruction"] == "authorize_once"
    assert first["replay_state"] == "COMMITTED_LOCAL"
    assert ledger_count(conn) == 1
    monkeypatch.delenv("SUMERAVERA_REPLAY_GATE_V3")
    retry = gate1.route(PAYLOAD, old_sig(nonce, ts), nonce, ts)
    assert retry["retrieved"] is True
    assert retry["instruction"] == "none_retrieval"
    assert retry["payment_id"] == first["payment_id"]
    assert retry["ledger_seq"] == first["ledger_seq"]
    assert ledger_count(conn) == 1  # no double execution
    conn.close()

    # Old path first (hold store present), v3 retry.
    clock2 = Clock(time.time())
    store2, _ = make_gate(tmp_path, clock=clock2, name="gate2.db")
    gate2, conn2 = make_gate1(replay_gate=store2)
    ts2 = clock2.t
    nonce2 = "crosspath-0002"
    first2 = gate2.route(PAYLOAD, old_sig(nonce2, ts2), nonce2, ts2)
    assert first2["tier"] == "STABLE"
    assert first2["payment_id"] == nonce2  # old-path convention
    assert ledger_count(conn2) == 1
    monkeypatch.setenv("SUMERAVERA_REPLAY_GATE_V3", "1")
    sig2 = sign(KEY_A, "client-a", nonce2, ts2, PAYLOAD).hex()
    retry2 = gate2.route(PAYLOAD, sig2, nonce2, ts2)
    assert retry2["retrieved"] is True
    assert retry2["instruction"] == "none_retrieval"
    assert retry2["payment_id"] == nonce2
    assert ledger_count(conn2) == 1
    conn2.close()


def test_payment_id_assigned_once_conflict_rejected(tmp_path):
    gate, clock = make_gate(tmp_path)
    first = req(gate, clock, nonce="payid-00000001", payment_id="pay-1")
    assert first.decision is Decision.ADMITTED
    assert first.payment_id == "pay-1"
    runs = []
    clash = req(gate, clock, nonce="payid-00000002", payment_id="pay-1",
                handler=lambda: runs.append(1) or True)
    assert clash.decision is Decision.REJECT_PAYLOAD_MISMATCH
    assert clash.reason == "payment_id_conflict" and runs == []
    assert gate.payment_id_of("client-a", "payid-00000001") == "pay-1"


# -- A11 code-side: flag default off, no silent fallback ------------------

def test_a11_flag_default_off_and_v3_without_store_fails_closed(
        tmp_path, monkeypatch):
    gate1, conn = make_gate1()  # no store, flag off: pure old path
    now = time.time()
    r = gate1.route(PAYLOAD, old_sig("oldpath-000001", now),
                    "oldpath-000001", now)
    assert r["tier"] == "STABLE" and r["replay_state"] is None
    assert r["payment_id"] == "oldpath-000001"
    assert ledger_count(conn) == 1
    conn.close()

    monkeypatch.setenv("SUMERAVERA_REPLAY_GATE_V3", "1")
    gate2, conn2 = make_gate1()  # v3 on, nothing configured
    now = time.time()
    held = gate2.route(PAYLOAD, old_sig("oldpath-000002", now),
                       "oldpath-000002", now)
    assert held["action"] == "HELD_FOR_REVIEW"
    assert held["reason"] == "replay_gate_unavailable"
    assert held["instruction"] == "none"
    assert ledger_count(conn2) == 0  # never fell back to old admission
    conn2.close()


def test_v3_ingress_auth_and_identity_burn(tmp_path, monkeypatch):
    clock = Clock(time.time())
    store, _ = make_gate(tmp_path, clock=clock)
    gate1, conn = make_gate1(replay_gate=store)
    monkeypatch.setenv("SUMERAVERA_REPLAY_GATE_V3", "1")
    ts = clock.t
    bad = gate1.route(PAYLOAD, "00" * 32, "v3nonce-000001", ts)
    assert bad["tier"] == "QUARANTINE" and bad["reason"] == "auth"
    assert store.row_count() == 0 and ledger_count(conn) == 0
    # Same nonce with the correct per-client signature then admits:
    # the bad attempt consumed nothing.
    sig = sign(KEY_A, "client-a", "v3nonce-000001", ts, PAYLOAD).hex()
    ok = gate1.route(PAYLOAD, sig, "v3nonce-000001", ts)
    assert ok["tier"] == "STABLE" and ledger_count(conn) == 1
    conn.close()

def test_rollback_serialized_lifecycle_and_crash_recovery(tmp_path):
    """DI Dec 16: credential checks are not a lifecycle. Same-token
    release/duplicate launch during active handoff refused;
    crash in launching blocks until attested recovery."""
    import rollback_control as rc
    clock = Clock(time.time())
    store, _ = make_gate(tmp_path, clock=clock)
    db = str(tmp_path / "gate.db")
    ok = rc.preflight(db, "op", drain_timeout_seconds=1.0)
    assert ok["authorized"] is True
    tok = ok["handoff_token"]
    assert rc.fence_state(db)["lifecycle"] == "claimed"
    # Launch begins exactly once; duplicate same-token refused.
    assert rc.begin_launch(db, tok) is True
    assert rc.begin_launch(db, tok) is False
    # Same-token release + attestation during launch refused.
    r = rc.release_pause(db, "op", handoff_confirmed=True, handoff_token=tok)
    assert r["released"] is False and r["reason"] == "handoff_in_progress"
    # Same-token preflight during launch refused.
    dup = rc.preflight(db, "op", drain_timeout_seconds=0.1, handoff_token=tok)
    assert dup["authorized"] is False
    # Crash recovery: launching persists; unattested recovery refused.
    assert rc.recover_launch(db, "op", tok)["recovered"] is False
    assert rc.release_pause(db, "op", handoff_confirmed=True, handoff_token=tok)["released"] is False
    assert rc.recover_launch(db, "op", tok, outcome_confirmed=True)["recovered"] is True
    assert rc.fence_state(db)["lifecycle"] == "failed"
    assert rc.release_pause(db, "op", handoff_confirmed=True, handoff_token=tok)["released"] is True
    # Normal terminal path: claimed->launching->launched->release.
    ok2 = rc.preflight(db, "op", drain_timeout_seconds=1.0)
    tok2 = ok2["handoff_token"]
    assert rc.begin_launch(db, tok2) is True
    assert rc.finish_launch(db, tok2, 0) is True
    assert rc.finish_launch(db, tok2, 0) is False
    assert rc.release_pause(db, "op", handoff_confirmed=True, handoff_token=tok2)["released"] is True
