#!/usr/bin/env python3
"""SumerAvera Gate 1 -- minimal deterministic ingress gate.

Gate 1 is the first (and only) ingress gate in the protocol repos. It is
built from the repos' own primitives only:

  * edge_guardian.EdgeTelemetryGuardian -- HMAC-SHA256 verification over the
    canonical ``nonce:timestamp:payload`` frame, replay rejection, 65s past /
    5s future skew bounds, fail-closed without a provisioned secret.
  * local_ledger -- SQLite hash-chained state ledger (append_state_entry /
    verify_chain_integrity).

Three-tier routing (status codes mirror the console's historical tiers):

  * STABLE (200)      -- verified and fresh (timestamp within 5s of now).
                        Accepted as canonical; appended to the ledger.
  * REBALANCING (202) -- verified but drifted (5s < age <= 65s, the
                        guardian's past-skew bound). Accepted for
                        deterministic ordering; appended to the ledger.
                        ALSO the tier for an identity REVIEW (Gate 3
                        fuzzy match, or an exact name with a mismatched
                        ZIP): held for secondary review, action
                        HELD_FOR_REVIEW, and -- unlike drifted
                        REBALANCING -- NOT appended to the ledger. A
                        held packet never enters the verified ledger.
  * QUARANTINE (403)  -- guardian rejected the frame (bad signature,
                        replay, stale/future timestamp, bad nonce), OR
                        the provider named in the claim is on the
                        excluded-provider watchlist (Gate 2 exact
                        match, reason "identity_excluded"). Isolated:
                        nothing is written to the state ledger, so a
                        rejected payload can never pollute it.

Identity screening (Gates 2 and 3, gates.py) is additive: it runs
after the guardian verifies the frame. Screening is off only when a
watchlist is explicitly disabled (``Watchlist.disabled()``) -- with
no list configured, or a configured list unreadable, the screening
data is unavailable and an identity-bearing packet is held for
review (REBALANCING / HELD_FOR_REVIEW), never routed as verified
(fail-closed, 2026-12-09, Historical Fraud Replay 001). Note the
ordering consequence: the guardian records the nonce during
verification, before the identity check runs, so on this path an
identity-rejected or identity-held packet's nonce IS consumed
(unlike POST /verify, where the check runs before the nonce claim).
The packet is still quarantined or held and never reaches the ledger
either way.

Deliberately NOT included: the AI Studio console app's SettlementEngine,
trust vault, and 5% extraction. Those belong to the console demo, not to
the protocol repos.

The gate fails closed: importing edge_guardian requires
SUMERAVERA_SECRET_KEY (or legacy SUMER_SECRET_ZERO_DRIFT) to be set and
>= 32 bytes, so this module refuses to load without a provisioned key.

Threading: a single Gate1 may be shared across worker threads when
constructed with ledger_db_path (one ledger connection per calling
thread); a ledger_conn is only safe from the thread that created it,
because a sqlite3 connection must never be shared across threads.

Replay gate v3 (2026-12-16, review branch): admission through
replay_gate.ReplayGate is behind env ``SUMERAVERA_REPLAY_GATE_V3``
(default off). Flag on: per-client HMAC (replay_gate.sign, hex or
bytes), durable PENDING before screening/ledger, receipt-only
retries, PENDING/UNKNOWN holds. Flag off is the old guardian path
PLUS the same durable hold check whenever a hold store is present
(injected ``replay_gate=`` or an existing file at env
``SUMERAVERA_REPLAY_GATE_DB``): unresolved PENDING/UNKNOWN is held
REVIEW ``reconciliation_required`` / instruction ``none``, terminal
records return their stored receipt, and old-path outcomes are
recorded into the store so cross-path retries keep one payment_id.
With no hold store present, flag-off behavior is unchanged.
``SUMERAVERA_REPLAY_SIMULATE_NON_ENFORCING_BINARY=1`` (or the
constructor flag) simulates a rollback binary that cannot enforce
the shared hold: while any PENDING/UNKNOWN is unresolved, ALL new
authorizations pause; they resume only when the queue is empty.
That simulation is new code, so it is not rollback evidence by
itself: actual rollback is gated independently by
``rollback_control.py preflight``, which refuses to launch the
rollback binary while holds are unresolved (or the store is
unreadable) and engages an authorization-pause sentinel
(``SUMERAVERA_AUTHORIZATION_PAUSE_FILE``, else
``<SUMERAVERA_REPLAY_GATE_DB>.authorizations-paused``, else derived
from an injected gate's db_path). This module checks that sentinel
in EVERY mode before any authorization; release happens only
through rollback_control once the queue is verifiably empty.
Env construction of the v3 gate also reads
``SUMERAVERA_REPLAY_CLIENT_KEYS_JSON`` ({"client": "key" or
"hex:<hex>"}) and ``SUMERAVERA_REPLAY_OPERATORS`` (comma-separated
resolution allowlist). V3 with no gate/store/keys fails closed held,
never silently falls back to the old path. Return dicts keep every
legacy key and add payment_id, instruction, verdict, client_id,
replay_state, retrieved.
"""

import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from typing import Optional

from edge_guardian import EdgeTelemetryGuardian
from gates import screen_identity
from local_ledger import append_state_entry, get_connection, initialize_ledger
from watchlist import get_default_watchlist

# A verified packet whose timestamp is this fresh is canonical.
STABLE_DRIFT_SECONDS = 5.0

# The guardian's past-skew bound. A verified packet older than this cannot
# exist (the guardian rejects it), so REBALANCING spans (5s, 65s].
MAX_DRIFT_SECONDS = 65.0


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in (
        "1", "true", "yes", "on")


def _verify_old_mac(payload, signature, nonce, timestamp) -> bool:
    """Guardian-frame MAC check WITHOUT consuming the guardian nonce.
    Used only to authenticate a hold/receipt lookup on the old path,
    so a stored outcome is never revealed to an unauthenticated
    caller and a receipt retry is not eaten by the guardian cache."""
    secret = (os.environ.get("SUMERAVERA_SECRET_KEY")
              or os.environ.get("SUMER_SECRET_ZERO_DRIFT") or "")
    if len(secret.encode("utf-8")) < 32 or not isinstance(signature, str):
        return False
    try:
        msg = f"{nonce}:{int(float(timestamp))}:".encode("utf-8") + payload
    except (TypeError, ValueError):
        return False
    expected = hmac.new(secret.encode("utf-8"), msg,
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


class Gate1:
    """Minimal Gate 1: verify, route, and (for accepted packets) record.

    Ledger recording takes one of two forms:

      * ``ledger_conn`` -- a caller-owned sqlite3 connection. The caller
        must only use it from the thread that created it (a sqlite3
        connection must never be shared across threads). Kept for
        single-threaded callers and tests.
      * ``ledger_db_path`` -- the gate opens one ledger connection per
        calling thread, lazily, so a single Gate1 can be shared across
        worker threads. This is the form a threaded server should use.
        Must be a file path, not ":memory:" (each thread would get its
        own separate in-memory database).

    Pass one or the other, not both. When neither is given, the gate
    HOLDS every packet (REBALANCING / HELD_FOR_REVIEW, reason
    "ledger_unavailable"): an authorization that cannot be audited
    must never be accepted. This guard is always on (Director
    decision, 2026-12-12); there is no production-mode opt-in. The
    only off-state is the explicit, named ``allow_no_ledger=True``
    for deliberate non-production use.

    ``watchlist`` is a watchlist.Watchlist instance; None means "use
    the process default" (SUMERAVERA_WATCHLIST_PATH or watchlist.txt in
    the working directory, else the screening data is unavailable --
    fail-closed, so an identity-bearing packet is held for review).
    Pass watchlist.Watchlist.disabled() to force screening off.
    """

    def __init__(
        self,
        guardian: Optional[EdgeTelemetryGuardian] = None,
        ledger_conn=None,
        ledger_db_path: Optional[str] = None,
        watchlist=None,
        allow_no_ledger: bool = False,
        replay_gate=None,
        replay_client_id: str = "default",
        simulate_non_enforcing_binary: bool = False,
    ) -> None:
        if ledger_conn is not None and ledger_db_path is not None:
            raise ValueError("pass ledger_conn or ledger_db_path, not both")
        self.guardian = guardian or EdgeTelemetryGuardian()
        self.ledger_conn = ledger_conn
        self.ledger_db_path = ledger_db_path
        self.watchlist = watchlist
        self.allow_no_ledger = allow_no_ledger
        self.replay_gate = replay_gate
        self.replay_client_id = replay_client_id
        self.simulate_non_enforcing_binary = simulate_non_enforcing_binary
        self._ledger_local = threading.local()
        self._env_replay_gate = None
        self._env_replay_gate_path = None

    # -- replay v3 helpers ----------------------------------------------
    def _hold_store(self, create: bool = False):
        """Injected replay gate, else env store. Flag-off (create=False)
        only touches an EXISTING store file, so pure old-path
        deployments gain no new file or behavior."""
        if self.replay_gate is not None:
            return self.replay_gate
        path = os.environ.get("SUMERAVERA_REPLAY_GATE_DB")
        if not path or (not create and not os.path.exists(path)):
            return None
        if self._env_replay_gate is not None and \
                self._env_replay_gate_path == path:
            return self._env_replay_gate
        keys = {}
        raw_keys = os.environ.get("SUMERAVERA_REPLAY_CLIENT_KEYS_JSON")
        if raw_keys:
            try:
                for client, value in json.loads(raw_keys).items():
                    if isinstance(value, str) and value.startswith("hex:"):
                        keys[client] = bytes.fromhex(value[4:])
                    elif isinstance(value, str):
                        keys[client] = value.encode("utf-8")
            except (ValueError, AttributeError):
                keys = {}  # unparseable keys: auth fails closed
        operators = [s.strip() for s in os.environ.get(
            "SUMERAVERA_REPLAY_OPERATORS", "").split(",") if s.strip()]
        from replay_gate import Config, ReplayGate
        self._env_replay_gate = ReplayGate(Config(
            keys=keys, db_path=path, operator_allowlist=operators))
        self._env_replay_gate_path = path
        return self._env_replay_gate

    @staticmethod
    def _decision(tier, status_code, action, reason, nonce, client_id,
                  payment_id=None, instruction="none", verdict="REVIEW",
                  drift_ms=None, ledger_seq=None, ledger_hash=None,
                  replay_state=None, retrieved=False) -> dict:
        return {
            "tier": tier, "status_code": status_code, "action": action,
            "reason": reason, "nonce": nonce, "drift_ms": drift_ms,
            "ledger_seq": ledger_seq, "ledger_hash": ledger_hash,
            "payment_id": payment_id, "instruction": instruction,
            "verdict": verdict, "client_id": client_id,
            "replay_state": replay_state, "retrieved": retrieved,
        }

    def _stored_response(self, result, nonce, client_id) -> dict:
        """Receipt-only / held response for an existing replay record.
        Caller has already authenticated the presentation."""
        from replay_gate import Decision
        if result.decision is Decision.REJECT_PAYLOAD_MISMATCH:
            return self._decision(
                "QUARANTINE", 403, "ISOLATED", "replay_payload_mismatch",
                nonce, client_id, payment_id=result.payment_id,
                verdict="EXCLUDED", replay_state=result.state)
        if result.state in ("PENDING", "UNKNOWN"):
            return self._decision(
                "REBALANCING", 202, "HELD_FOR_REVIEW",
                "reconciliation_required", nonce, client_id,
                payment_id=result.payment_id, verdict="REVIEW",
                replay_state=result.state)
        receipt = dict(result.receipt) if result.receipt else {}
        base = self._decision(
            receipt.get("tier", "REBALANCING"),
            receipt.get("status_code", 202),
            receipt.get("action", "RECEIPT_RETRIEVAL"),
            receipt.get("reason", result.reason or "replay"),
            nonce, client_id, payment_id=result.payment_id,
            instruction=result.instruction,
            verdict=receipt.get("verdict", "REVIEW"),
            drift_ms=receipt.get("drift_ms"),
            ledger_seq=receipt.get("ledger_seq"),
            ledger_hash=receipt.get("ledger_hash"),
            replay_state=result.state, retrieved=True)
        return base

    def _ledger_connection(self):
        """Return the connection route() should record on, or None."""
        if self.ledger_conn is not None:
            return self.ledger_conn
        if self.ledger_db_path is None:
            return None
        conn = getattr(self._ledger_local, "conn", None)
        if conn is not None:
            try:
                conn.execute("SELECT 1")
            except sqlite3.ProgrammingError:
                conn = None
        if conn is None:
            conn = get_connection(self.ledger_db_path)
            initialize_ledger(conn)
            self._ledger_local.conn = conn
        return conn

    def close(self) -> None:
        """Close the calling thread's ledger connection, if the gate opened
        one (ledger_db_path form). A no-op otherwise."""
        conn = getattr(self._ledger_local, "conn", None)
        if conn is not None:
            conn.close()
            del self._ledger_local.conn
        if self._env_replay_gate is not None:
            self._env_replay_gate.close()
            self._env_replay_gate = None
            self._env_replay_gate_path = None

    def route(
        self,
        payload: bytes,
        signature: str,
        nonce: str,
        timestamp,
        client_id: Optional[str] = None,
        payment_id: Optional[str] = None,
    ) -> dict:
        """Verify one ingress frame and return its routing decision.

        Legacy keys: tier, status_code, action, reason, nonce,
        drift_ms, ledger_seq, ledger_hash. Added keys: payment_id,
        instruction (authorize_once only on the original accepted
        ledger-writing decision; none_retrieval on a retrieved
        receipt; none otherwise), verdict, client_id, replay_state,
        retrieved.
        """
        client = client_id or self.replay_client_id
        v3 = _env_flag("SUMERAVERA_REPLAY_GATE_V3")
        store = self._hold_store(create=v3)

        # Independent rollback-control pause (rollback_control.py):
        # checked in every mode, before any authorization, whether
        # or not the v3 flag / simulation switch is set. The
        # sentinel is engaged/released only by that tool.
        pause_file = os.environ.get("SUMERAVERA_AUTHORIZATION_PAUSE_FILE")
        if not pause_file:
            db_path = os.environ.get("SUMERAVERA_REPLAY_GATE_DB")
            if not db_path and store is not None:
                db_path = getattr(getattr(store, "config", None),
                                  "db_path", None)
            if db_path:
                pause_file = db_path + ".authorizations-paused"
        if pause_file and os.path.exists(pause_file):
            return self._decision(
                "REBALANCING", 202, "HELD_FOR_REVIEW",
                "authorizations_paused_rollback_control", nonce, client,
                payment_id=payment_id, verdict="REVIEW",
                replay_state="UNKNOWN")

        # A4': a binary that cannot enforce the shared durable hold
        # pauses ALL new authorizations until every unresolved
        # PENDING/UNKNOWN is resolved. Availability yields.
        if (self.simulate_non_enforcing_binary or _env_flag(
                "SUMERAVERA_REPLAY_SIMULATE_NON_ENFORCING_BINARY")) \
                and store is not None:
            unresolved = store.unresolved_count()
            if unresolved is None or unresolved > 0:
                return self._decision(
                    "REBALANCING", 202, "HELD_FOR_REVIEW",
                    "authorizations_paused_reconciliation", nonce, client,
                    payment_id=payment_id, verdict="REVIEW",
                    replay_state="UNKNOWN")

        if v3:
            return self._route_v3(payload, signature, nonce, timestamp,
                                  client, payment_id, store)

        # Old path + hold check: an existing replay record is enforced
        # identically (held / receipt-only), after MAC authentication
        # that does not consume the guardian nonce.
        if store is not None:
            existing = store.hold_status(client, nonce, payload)
            if existing is not None:
                from replay_gate import Decision
                if existing.decision is Decision.REJECT_DEPENDENCY:
                    return self._decision(
                        "REBALANCING", 202, "HELD_FOR_REVIEW",
                        "reconciliation_required", nonce, client,
                        verdict="REVIEW", replay_state="UNKNOWN")
                if not _verify_old_mac(payload, signature, nonce,
                                       timestamp):
                    return self._decision(
                        "QUARANTINE", 403, "ISOLATED",
                        "verification_failed", nonce, client,
                        verdict="EXCLUDED")
                return self._stored_response(existing, nonce, client)

        # Production guard, always on: no ledger and no explicit
        # allow_no_ledger -> hold before the guardian, nonce kept.
        if (self.ledger_conn is None and self.ledger_db_path is None
                and not self.allow_no_ledger):
            return self._decision(
                "REBALANCING", 202, "HELD_FOR_REVIEW",
                "ledger_unavailable", nonce, client,
                payment_id=payment_id, verdict="REVIEW")

        # With a hold store present, new admissions also fail closed
        # at the reserved unresolved / capacity bounds (never by
        # dropping a hold).
        if store is not None:
            block = store.check_new_admission(client)
            if block is not None:
                return self._decision(
                    "REBALANCING", 202, "HELD_FOR_REVIEW", block.reason,
                    nonce, client, payment_id=payment_id, verdict="REVIEW")

        # Admission fence (rollback handoff): register in-flight in
        # the hold store BEFORE authorizing, atomically against the
        # fence. If rollback_control has engaged the fence, hold;
        # if we register first, preflight drains us (in_flight>0)
        # instead of observing an empty queue mid-authorization.
        if store is not None and not store.begin_external_admission():
            return self._decision(
                "REBALANCING", 202, "HELD_FOR_REVIEW",
                "authorizations_paused_admission_fence", nonce, client,
                payment_id=payment_id, verdict="REVIEW",
                replay_state="UNKNOWN")
        try:
            return self._route_old_authorize(
                payload, signature, nonce, timestamp, client,
                payment_id, store)
        finally:
            if store is not None:
                store.end_external_admission()

    def _route_old_authorize(self, payload, signature, nonce,
                             timestamp, client, payment_id, store):
        if not self.guardian.verify_edge_ingress(
                payload, signature, nonce, timestamp):
            return self._decision(
                "QUARANTINE", 403, "ISOLATED", "verification_failed",
                nonce, client, verdict="EXCLUDED")

        result = self._screen_and_record(
            payload, nonce, timestamp, client,
            payment_id or nonce,
            include_payment_id=store is not None or payment_id is not None)
        if store is not None:
            # Record the old-path outcome durably so a cross-path (v3)
            # retry is receipt-only under the same payment_id. The
            # guardian already consumed this nonce, so identity
            # held/excluded outcomes burn it here too (Gate 1 ordering,
            # documented above). Cross-DB seam: if recording fails
            # after a ledger append, instruction is withdrawn (none)
            # and the packet is held for reconciliation.
            state = ("COMMITTED_LOCAL" if result["verdict"] == "CLEAR"
                     and result["ledger_seq"] is not None else "FAILED")
            if result["verdict"] == "CLEAR" and \
                    result["ledger_seq"] is None:
                state = "FAILED"  # allow_no_ledger: no local commit
            recorded = store.record_external(
                client, nonce, payload, result["payment_id"], state,
                receipt=result, reason=result["reason"])
            from replay_gate import Decision
            if recorded.decision in (Decision.REJECT_DEPENDENCY,
                                     Decision.REJECT_PAYLOAD_MISMATCH):
                held = dict(result)
                held.update(tier="REBALANCING", status_code=202,
                            action="HELD_FOR_REVIEW",
                            reason="reconciliation_required",
                            instruction="none", verdict="REVIEW",
                            replay_state="UNKNOWN")
                return held
            result = dict(result)
            result["replay_state"] = recorded.state
            result["payment_id"] = recorded.payment_id
        return result

    def _screen_and_record(self, payload, nonce, timestamp, client,
                           payment_id, include_payment_id) -> dict:
        """Identity screening (Gates 2/3) then ledger append. Shared by
        the old path (after guardian verification) and the v3 path
        (inside the durable PENDING reservation)."""
        wl = self.watchlist if self.watchlist is not None \
            else get_default_watchlist()
        identity = screen_identity(payload, wl)
        if identity.verdict == "EXCLUDED":
            return self._decision(
                "QUARANTINE", 403, "ISOLATED", "identity_excluded",
                nonce, client, payment_id=payment_id, verdict="EXCLUDED")
        drift_s = time.time() - float(timestamp)
        if identity.verdict == "REVIEW":
            return self._decision(
                "REBALANCING", 202, "HELD_FOR_REVIEW", "identity_review",
                nonce, client, payment_id=payment_id, verdict="REVIEW",
                drift_ms=round(drift_s * 1000, 3))
        if drift_s <= STABLE_DRIFT_SECONDS:
            tier, status_code, action = "STABLE", 200, "ACCEPTED_CANONICAL"
        else:
            tier, status_code, action = "REBALANCING", 202, "AUTO_STAGED"
        ledger_seq = None
        ledger_hash = None
        ledger_conn = self._ledger_connection()
        if ledger_conn is not None:
            entry = {"event": "gate1_ingress", "tier": tier,
                     "nonce": nonce,
                     "drift_ms": round(drift_s * 1000, 3)}
            if include_payment_id:
                # Ledger payment_id UNIQUE is the final backstop
                # against a second committed entry for this payment.
                entry["payment_id"] = payment_id
            ledger_seq, ledger_hash = append_state_entry(ledger_conn, entry)
        return self._decision(
            tier, status_code, action, "verified", nonce, client,
            payment_id=payment_id,
            instruction="authorize_once" if ledger_seq is not None
            else "none",
            verdict="CLEAR", drift_ms=round(drift_s * 1000, 3),
            ledger_seq=ledger_seq, ledger_hash=ledger_hash)

    def _route_v3(self, payload, signature, nonce, timestamp, client,
                  payment_id, store) -> dict:
        """Replay-gate v3 admission. Fails closed held when no gate is
        configured or no ledger exists; never falls back to old path."""
        from replay_gate import Decision
        if store is None:
            return self._decision(
                "REBALANCING", 202, "HELD_FOR_REVIEW",
                "replay_gate_unavailable", nonce, client,
                payment_id=payment_id, verdict="REVIEW")
        if self.ledger_conn is None and self.ledger_db_path is None:
            # V3 COMMITTED_LOCAL must mean a ledger row exists;
            # allow_no_ledger cannot support that claim.
            return self._decision(
                "REBALANCING", 202, "HELD_FOR_REVIEW",
                "ledger_unavailable", nonce, client,
                payment_id=payment_id, verdict="REVIEW")
        reserved = store.reserve(client, nonce, timestamp, payload,
                                 signature, payment_id=payment_id)
        if reserved.decision is not Decision.RESERVED:
            if reserved.decision in (
                    Decision.REJECT_REPLAY, Decision.REJECT_IN_FLIGHT,
                    Decision.HELD_UNKNOWN,
                    Decision.REJECT_PAYLOAD_MISMATCH):
                return self._stored_response(reserved, nonce, client)
            if reserved.decision in (Decision.REJECT_CAPACITY,
                                     Decision.REJECT_QUOTA,
                                     Decision.REJECT_DEPENDENCY):
                return self._decision(
                    "REBALANCING", 202, "HELD_FOR_REVIEW", reserved.reason,
                    nonce, client, payment_id=reserved.payment_id,
                    verdict="REVIEW", replay_state=reserved.state)
            return self._decision(
                "QUARANTINE", 403, "ISOLATED",
                reserved.reason or "verification_failed", nonce, client,
                payment_id=reserved.payment_id, verdict="EXCLUDED",
                replay_state=reserved.state)
        # Durable PENDING committed; handler (screen + ledger) runs now.
        try:
            result = self._screen_and_record(
                payload, nonce, timestamp, client, reserved.payment_id,
                include_payment_id=True)
        except Exception:
            store.complete(client, nonce, ok=False,
                           reason="handler_failed_burned")
            return self._decision(
                "REBALANCING", 202, "HELD_FOR_REVIEW",
                "handler_failed_burned", nonce, client,
                payment_id=reserved.payment_id, verdict="REVIEW",
                replay_state="FAILED")
        ok = result["verdict"] == "CLEAR" \
            and result["ledger_seq"] is not None
        completed = store.complete(
            client, nonce, ok=ok, receipt=result,
            reason="committed_local" if ok else result["reason"])
        if completed.decision in (Decision.HELD_UNKNOWN,
                                  Decision.REJECT_DEPENDENCY):
            # Deadline passed mid-handler or outcome unrecordable:
            # hold for reconciliation, withdraw the instruction.
            held = dict(result)
            held.update(tier="REBALANCING", status_code=202,
                        action="HELD_FOR_REVIEW",
                        reason="reconciliation_required",
                        instruction="none", verdict="REVIEW",
                        replay_state=completed.state or "UNKNOWN")
            return held
        result = dict(result)
        result["replay_state"] = completed.state
        result["payment_id"] = completed.payment_id
        if not ok:
            result["instruction"] = "none"
        return result


if __name__ == "__main__":
    # Smoke check: requires SUMERAVERA_SECRET_KEY in the environment.
    # Uses an in-memory ledger; writes nothing to disk.
    import sys

    from local_ledger import get_connection, initialize_ledger, verify_chain_integrity

    key = os.environ.get("SUMERAVERA_SECRET_KEY") or os.environ.get(
        "SUMER_SECRET_ZERO_DRIFT", ""
    )
    if len(key.encode("utf-8")) < 32:
        print("[GATE1] SUMERAVERA_SECRET_KEY (>= 32 bytes) is required.", file=sys.stderr)
        sys.exit(1)

    secret = key.encode("utf-8")
    conn = get_connection(":memory:")
    initialize_ledger(conn)
    gate = Gate1(ledger_conn=conn)

    def _sign(nonce, ts, payload):
        msg = f"{nonce}:{int(ts)}:".encode("utf-8") + payload
        return hmac.new(secret, msg, hashlib.sha256).hexdigest()

    payload = b'{"gate": 1, "smoke": true}'
    now = time.time()
    fresh = gate.route(payload, _sign("g1-fresh", now, payload), "g1-fresh", now)
    print(f"fresh packet   -> {fresh['tier']} {fresh['status_code']} ledger_seq={fresh['ledger_seq']}")
    bad = gate.route(payload, "00" * 32, "g1-bad", now)
    print(f"bad signature  -> {bad['tier']} {bad['status_code']} ledger_seq={bad['ledger_seq']}")
    old = now - 30
    drifted = gate.route(payload, _sign("g1-old", old, payload), "g1-old", old)
    print(f"30s-old packet -> {drifted['tier']} {drifted['status_code']} ledger_seq={drifted['ledger_seq']}")
    print(f"ledger chain valid: {verify_chain_integrity(conn)}")
    conn.close()
