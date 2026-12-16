#!/usr/bin/env python3
"""SumerAvera replay gate v3 (review-branch implementation, 2026-12-16).

Strengthened nonce admission + reconciliation, per PROPOSE-integration
amendments v2/v3 (DI acceptance requirements). Behind the ingress flag
``SUMERAVERA_REPLAY_GATE_V3`` (default off); see gate1_ingress.py.

Invariants
----------
* Identity is ``(client_id, nonce)`` only. Caller timestamp is signed
  but never enters identity.
* Per-client HMAC-SHA256 (canonical, length-prefixed) is verified
  BEFORE any allocation; a bad signature consumes nothing.
* A durable PENDING reservation (SQLite WAL, synchronous=FULL,
  PRIMARY KEY (client_id, nonce), payment_id UNIQUE) is committed
  BEFORE the handler runs. ``payment_id`` is assigned once at
  reservation (caller-supplied or generated) and never re-minted.
* Replay / hold check runs BEFORE quota and capacity, so a retry is
  never masked as a quota/capacity reject. Retries are receipt-only:
  committed -> stored receipt, instruction ``none_retrieval``;
  FAILED / NOT_EXECUTED -> recorded outcome, instruction ``none``;
  PENDING / UNKNOWN -> held, instruction ``none``. A retry never
  re-executes the handler and never mints a second payment_id.
* Hard global cap + per-client quota over the active (unexpired)
  set; no unexpired eviction; fail-closed at capacity.
* PENDING past its handler deadline becomes UNKNOWN -- a tombstone
  retained past retention expiry until a recorded operator
  resolution clears it. Expiry/time alone never clears a hold, and
  purge never deletes PENDING/UNKNOWN rows. Resolved rows are
  retained for the audit window (default 90 days), then purgeable.
* Reserved unresolved bound: PENDING+UNKNOWN count against a bound
  held apart from active admission capacity, and UNKNOWN tombstones
  against their own bound. Reaching either bound refuses NEW
  admissions fail-closed (``reconciliation_backlog``); a hold is
  never dropped, evicted, or expired to make room.
* Handler failure/exception burns the nonce: explicit
  HANDLER_FAILED_BURNED, state FAILED, never silently re-executed.
* Evidence states: COMMITTED_LOCAL (ledger row; local commit only),
  EXECUTED_DOWNSTREAM (processor/consumer receipt), NOT_EXECUTED
  (affirmative evidence only -- an aborted-before-effect record or a
  FINAL processor attestation of no such payment_id), UNKNOWN.
  Absence of a journal/ledger/receipt record is NOT evidence of
  non-execution: absent, unavailable, or conflicting evidence stays
  UNKNOWN.
* Operator resolution: allowlisted operator only (no client
  self-resolution), evidence reference + reason mandatory, evidence
  must classify to the claimed state, append-only audit (enforced by
  SQLite triggers; supersede-only, never edited/deleted).
  Attribution is accountability, not proof of outcome.
* Any storage failure fails closed (REJECT_DEPENDENCY / UNKNOWN).
* Admission fence (rollback handoff): ``replay_admission_fence``
  is engaged by rollback_control BEFORE it checks the queue.
  A new PENDING insert checks the fence inside its BEGIN IMMEDIATE
  transaction, and old-path admissions register in-flight in the
  same store before authorizing, so an admission either lands
  before the fence (counted PENDING / in-flight, rollback waits or
  refuses) or after it (held, no allocation). No window between
  queue-empty check and binary launch.

Limits (stated, not hidden): at-most-once handler execution, not
exactly-once; single-process quota/cap counting (UNIQUE still
prevents cross-process double-admit on a shared DB, counts can race
multi-process); Sybil clients can fill capacity (quota/cap bound the
damage, identity cost is the real control); cap sizing needs a
measured legitimate rate; wall-clock retention; key rotation /
revocation absent (keys are constructor input); cross-DB seam
between this store and the ledger remains (tombstone + ledger
payment_id UNIQUE are the mitigation, atomicity not claimed).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import sqlite3
import struct
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Dict, Iterable, List, Optional

DOMAIN = b"sumeravera-replay-v3"
MAX_CLIENT_LEN = 128
MAX_NONCE_LEN = 128
MIN_NONCE_LEN = 8
MAX_PAYLOAD_LEN = 1 << 20
MAX_PAYMENT_ID_LEN = 256
MAX_RECEIPT_BYTES = 65_536
# Fixed-size row estimate (hash only, bounded ids) incl. indexes, used
# only for the stated worst-case tombstone storage bound (A12).
ESTIMATED_ROW_BYTES = 512

STATE_PENDING = "PENDING"
STATE_COMMITTED_LOCAL = "COMMITTED_LOCAL"
STATE_EXECUTED_DOWNSTREAM = "EXECUTED_DOWNSTREAM"
STATE_FAILED = "FAILED"
STATE_UNKNOWN = "UNKNOWN"
STATE_NOT_EXECUTED = "NOT_EXECUTED"
UNRESOLVED_STATES = (STATE_PENDING, STATE_UNKNOWN)
TERMINAL_STATES = (
    STATE_COMMITTED_LOCAL, STATE_EXECUTED_DOWNSTREAM,
    STATE_FAILED, STATE_NOT_EXECUTED,
)

# Operator resolution decisions -> resulting state.
RESOLUTION_DECISIONS = {
    "CONFIRM_COMMITTED_LOCAL": STATE_COMMITTED_LOCAL,
    "CONFIRM_EXECUTED_DOWNSTREAM": STATE_EXECUTED_DOWNSTREAM,
    "CONFIRM_NOT_EXECUTED": STATE_NOT_EXECUTED,
    "REMAINS_UNKNOWN": STATE_UNKNOWN,
}


class Decision(Enum):
    ADMITTED = "admitted"
    RESERVED = "reserved"
    HANDLER_FAILED_BURNED = "handler_failed_burned"
    REJECT_AUTH = "reject_auth"
    REJECT_INVALID = "reject_invalid"
    REJECT_STALE = "reject_stale"
    REJECT_FUTURE = "reject_future"
    REJECT_REPLAY = "reject_replay"
    REJECT_IN_FLIGHT = "reject_in_flight"
    HELD_UNKNOWN = "held_unknown"
    REJECT_PAYLOAD_MISMATCH = "reject_payload_mismatch"
    REJECT_QUOTA = "reject_quota"
    REJECT_CAPACITY = "reject_capacity"
    REJECT_DEPENDENCY = "reject_dependency"


@dataclass
class Result:
    decision: Decision
    state: Optional[str] = None
    payment_id: Optional[str] = None
    reason: str = ""
    instruction: str = "none"  # authorize_once | none_retrieval | none
    receipt: Optional[dict] = None
    evidence_state: Optional[str] = None


@dataclass
class Evidence:
    """Evidence offered for reconciliation. ``None`` = absent or
    unavailable; absence is never evidence of non-execution."""
    ledger_row_present: Optional[bool] = None
    processor_receipt_present: Optional[bool] = None
    handler_journal_executed: Optional[bool] = None
    # Affirmative non-execution records (positive records, not gaps):
    affirmative_not_executed_record: bool = False  # aborted-before-effect
    processor_attestation_no_payment_final: bool = False
    # A non-final attestation proves nothing yet:
    processor_attestation_no_payment_nonfinal: bool = False
    evidence_unavailable: bool = False
    conflicting: bool = False


def classify_evidence(evidence: Optional[Evidence]) -> str:
    """Classify evidence into an evidence state (amendment v3 §1,
    A6 mixed-evidence tightening 2026-12-16).

    Absent / unavailable / conflicting -> UNKNOWN. In particular a
    required source marked unavailable (``evidence_unavailable``)
    alongside ANY disposition claim -- ledger row, processor
    receipt, affirmative not-executed record, or final attestation
    -- stays UNKNOWN: a claim whose required source could not be
    checked is not evidence for that disposition, and the
    unavailability flag is enforced here in the classifier, not
    left to callers. A ledger row alone is COMMITTED_LOCAL only,
    never downstream execution. NOT_EXECUTED requires affirmative
    evidence and no positive execution record.
    """
    if evidence is None or evidence.conflicting \
            or evidence.evidence_unavailable:
        return STATE_UNKNOWN
    affirmative_not = (
        evidence.affirmative_not_executed_record
        or evidence.processor_attestation_no_payment_final
    )
    positive = (
        evidence.processor_receipt_present is True
        or evidence.ledger_row_present is True
        or evidence.handler_journal_executed is True
    )
    if affirmative_not and positive:
        return STATE_UNKNOWN  # conflicting: never resolved by preference
    if evidence.processor_receipt_present is True:
        return STATE_EXECUTED_DOWNSTREAM
    if evidence.ledger_row_present is True:
        return STATE_COMMITTED_LOCAL
    if affirmative_not:
        return STATE_NOT_EXECUTED
    # Journal-executed alone, non-final attestation, unavailable
    # source, or plain absence: outcome still unknown.
    return STATE_UNKNOWN


@dataclass
class Config:
    keys: Dict[str, bytes]           # client_id -> HMAC key (per-client)
    db_path: str
    max_global_entries: int = 10_000
    max_per_client: int = 200
    retention_seconds: float = 300.0
    max_past_seconds: float = 65.0
    max_future_seconds: float = 5.0
    handler_deadline_seconds: float = 60.0
    # Reserved bounds, held apart from active admission capacity.
    max_unresolved_entries: int = 1_000   # PENDING + UNKNOWN
    max_unknown_tombstones: int = 1_000   # UNKNOWN only
    resolved_retention_seconds: float = 90 * 24 * 3600.0  # audit window
    operator_allowlist: Iterable[str] = field(default_factory=tuple)


def _lp(field_bytes: bytes) -> bytes:
    return struct.pack(">I", len(field_bytes)) + field_bytes


def canonical(client_id: str, nonce: str, timestamp: float,
              payload: bytes) -> bytes:
    """Length-prefixed canonical form; timestamp signed, NOT identity."""
    ts_us = int(round(timestamp * 1_000_000))
    return b"".join([
        _lp(DOMAIN),
        _lp(client_id.encode()),
        _lp(nonce.encode()),
        _lp(struct.pack(">q", ts_us)),
        _lp(hashlib.sha256(payload).digest()),
    ])


def sign(key: bytes, client_id: str, nonce: str, timestamp: float,
         payload: bytes) -> bytes:
    if isinstance(key, str):
        key = key.encode()
    return hmac.new(key, canonical(client_id, nonce, timestamp, payload),
                    hashlib.sha256).digest()


class ReplayGate:
    def __init__(self, config: Config,
                 clock: Callable[[], float] = time.time,
                 fault_hook: Optional[Callable[[str], None]] = None):
        self.config = config
        self._clock = clock
        self._fault_hook = fault_hook or (lambda point: None)
        self._lock = threading.Lock()
        self._conn: Optional[sqlite3.Connection] = None
        self._available = False
        try:
            conn = sqlite3.connect(config.db_path, check_same_thread=False,
                                   isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS replay_records ("
                " client_id TEXT NOT NULL,"
                " nonce TEXT NOT NULL,"
                " payload_hash BLOB NOT NULL,"
                " payment_id TEXT NOT NULL UNIQUE,"
                " state TEXT NOT NULL CHECK(state IN"
                "   ('PENDING','COMMITTED_LOCAL','EXECUTED_DOWNSTREAM',"
                "    'FAILED','UNKNOWN','NOT_EXECUTED')),"
                " admitted_at REAL NOT NULL,"
                " expires_at REAL NOT NULL,"
                " deadline_at REAL NOT NULL,"
                " resolved_at REAL,"
                " reason TEXT,"
                " receipt_json TEXT,"
                " PRIMARY KEY (client_id, nonce))")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_replay_expires"
                         " ON replay_records(expires_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_replay_client"
                         " ON replay_records(client_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_replay_state"
                         " ON replay_records(state)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS replay_resolutions ("
                " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                " client_id TEXT NOT NULL,"
                " nonce TEXT NOT NULL,"
                " payment_id TEXT,"
                " operator_id TEXT NOT NULL,"
                " decision TEXT NOT NULL,"
                " prev_state TEXT NOT NULL,"
                " new_state TEXT NOT NULL,"
                " evidence_state TEXT NOT NULL,"
                " evidence_ref TEXT NOT NULL,"
                " reason TEXT NOT NULL,"
                " created_at REAL NOT NULL)")
            # Append-only audit: supersede by a later row, never edit.
            conn.execute(
                "CREATE TRIGGER IF NOT EXISTS replay_resolutions_no_update"
                " BEFORE UPDATE ON replay_resolutions"
                " BEGIN SELECT RAISE(ABORT, 'resolutions are append-only');"
                " END")
            conn.execute(
                "CREATE TRIGGER IF NOT EXISTS replay_resolutions_no_delete"
                " BEFORE DELETE ON replay_resolutions"
                " BEGIN SELECT RAISE(ABORT, 'resolutions are append-only');"
                " END")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS replay_admission_fence ("
                " id INTEGER PRIMARY KEY CHECK(id=1),"
                " engaged INTEGER NOT NULL DEFAULT 0,"
                " in_flight INTEGER NOT NULL DEFAULT 0,"
                " operator TEXT, reason TEXT, engaged_at REAL)")
            conn.execute(
                "INSERT OR IGNORE INTO replay_admission_fence"
                " (id, engaged, in_flight) VALUES (1, 0, 0)")
            self._conn = conn
            self._available = True
        except sqlite3.Error:
            self._conn = None
            self._available = False  # fail-closed

    # -- internals (lock held) -----------------------------------------
    def _transition_overdue_locked(self, now: float) -> int:
        cur = self._conn.execute(
            "UPDATE replay_records SET state='UNKNOWN',"
            " reason='reconciliation_required'"
            " WHERE state='PENDING' AND deadline_at <= ?", (now,))
        return cur.rowcount

    def _purge_locked(self, now: float) -> dict:
        """Transition overdue PENDING -> UNKNOWN; delete only resolved
        rows past the audit window. Never deletes a hold, never evicts
        an unexpired row."""
        transitioned = self._transition_overdue_locked(now)
        cutoff = now - self.config.resolved_retention_seconds
        cur = self._conn.execute(
            "DELETE FROM replay_records WHERE state IN"
            " ('COMMITTED_LOCAL','EXECUTED_DOWNSTREAM','FAILED',"
            "  'NOT_EXECUTED')"
            " AND COALESCE(resolved_at, admitted_at) <= ?", (cutoff,))
        return {"transitioned_unknown": transitioned, "purged": cur.rowcount}

    def _row_locked(self, client_id: str, nonce: str):
        return self._conn.execute(
            "SELECT payload_hash, payment_id, state, receipt_json, reason"
            " FROM replay_records WHERE client_id=? AND nonce=?",
            (client_id, nonce)).fetchone()

    def _fence_engaged_locked(self) -> bool:
        # Missing fence row/table = cannot prove admissions are
        # open; fail closed as engaged.
        try:
            row = self._conn.execute(
                "SELECT engaged FROM replay_admission_fence"
                " WHERE id=1").fetchone()
        except sqlite3.Error:
            return True
        return row is None or bool(row[0])

    def fence_engaged(self) -> bool:
        with self._lock:
            if not self._available or self._conn is None:
                return True
            return self._fence_engaged_locked()

    def begin_external_admission(self) -> bool:
        """Old-path admission registration, BEFORE authorizing.

        Atomically (BEGIN IMMEDIATE, same store the fence lives in):
        if the fence is engaged, refuse; else count this admission
        in-flight so rollback preflight drains it instead of
        observing an empty queue mid-authorization. Caller MUST
        pair with end_external_admission() in a finally block.
        """
        with self._lock:
            if not self._available or self._conn is None:
                return False
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    if self._fence_engaged_locked():
                        self._conn.execute("ROLLBACK")
                        return False
                    self._conn.execute(
                        "UPDATE replay_admission_fence"
                        " SET in_flight=in_flight+1 WHERE id=1")
                    self._conn.execute("COMMIT")
                    return True
                except BaseException:
                    self._conn.execute("ROLLBACK")
                    raise
            except sqlite3.Error:
                return False

    def end_external_admission(self) -> None:
        with self._lock:
            if not self._available or self._conn is None:
                return
            try:
                self._conn.execute(
                    "UPDATE replay_admission_fence"
                    " SET in_flight=MAX(in_flight-1,0) WHERE id=1")
            except sqlite3.Error:
                pass  # a stuck count only delays rollback (fail closed)

    def _counts_locked(self, now: float, client_id: str):
        unresolved = self._conn.execute(
            "SELECT COUNT(*) FROM replay_records"
            " WHERE state IN ('PENDING','UNKNOWN')").fetchone()[0]
        unknown = self._conn.execute(
            "SELECT COUNT(*) FROM replay_records"
            " WHERE state='UNKNOWN'").fetchone()[0]
        active = self._conn.execute(
            "SELECT COUNT(*) FROM replay_records"
            " WHERE expires_at > ? AND state != 'UNKNOWN'",
            (now,)).fetchone()[0]
        client_active = self._conn.execute(
            "SELECT COUNT(*) FROM replay_records"
            " WHERE client_id=? AND expires_at > ? AND state != 'UNKNOWN'",
            (client_id, now)).fetchone()[0]
        return unresolved, unknown, active, client_active

    def _capacity_block_locked(self, now: float,
                               client_id: str) -> Optional[Result]:
        unresolved, unknown, active, client_active = \
            self._counts_locked(now, client_id)
        if (unresolved >= self.config.max_unresolved_entries
                or unknown >= self.config.max_unknown_tombstones):
            return Result(Decision.REJECT_CAPACITY,
                          reason="reconciliation_backlog")
        if client_active >= self.config.max_per_client:
            return Result(Decision.REJECT_QUOTA, reason="quota")
        if active >= self.config.max_global_entries:
            return Result(Decision.REJECT_CAPACITY, reason="capacity")
        return None

    @staticmethod
    def _receipt_of(row) -> Optional[dict]:
        if row is None or not row[3]:
            return None
        try:
            return json.loads(row[3])
        except (ValueError, TypeError):
            return None

    def _existing_result(self, row, payload_hash: bytes) -> Result:
        stored_hash, payment_id, state = row[0], row[1], row[2]
        if not hmac.compare_digest(stored_hash, payload_hash):
            return Result(Decision.REJECT_PAYLOAD_MISMATCH, state,
                          payment_id, reason="payload_mismatch")
        receipt = self._receipt_of(row)
        if state == STATE_PENDING:
            return Result(Decision.REJECT_IN_FLIGHT, state, payment_id,
                          reason="reconciliation_required", receipt=receipt)
        if state == STATE_UNKNOWN:
            return Result(Decision.HELD_UNKNOWN, state, payment_id,
                          reason="reconciliation_required", receipt=receipt)
        instruction = ("none_retrieval" if state in
                       (STATE_COMMITTED_LOCAL, STATE_EXECUTED_DOWNSTREAM)
                       else "none")
        return Result(Decision.REJECT_REPLAY, state, payment_id,
                      reason=row[4] or "replay", instruction=instruction,
                      receipt=receipt)

    # -- admission ------------------------------------------------------
    def reserve(self, client_id: str, nonce: str, timestamp: float,
                payload: bytes, signature,
                payment_id: Optional[str] = None) -> Result:
        """Authenticate and durably reserve PENDING. No handler runs."""
        if (not isinstance(client_id, str) or not client_id
                or len(client_id) > MAX_CLIENT_LEN
                or not isinstance(nonce, str)
                or not (MIN_NONCE_LEN <= len(nonce) <= MAX_NONCE_LEN)
                or not isinstance(payload, (bytes, bytearray))
                or len(payload) > MAX_PAYLOAD_LEN
                or isinstance(timestamp, bool)
                or not isinstance(timestamp, (int, float))
                or not math.isfinite(float(timestamp))
                or (payment_id is not None
                    and (not isinstance(payment_id, str) or not payment_id
                         or len(payment_id) > MAX_PAYMENT_ID_LEN))):
            return Result(Decision.REJECT_INVALID, reason="invalid")
        payload = bytes(payload)
        if isinstance(signature, str):
            try:
                signature = bytes.fromhex(signature)
            except ValueError:
                return Result(Decision.REJECT_AUTH, reason="auth")
        if not isinstance(signature, (bytes, bytearray)):
            return Result(Decision.REJECT_INVALID, reason="invalid")

        # Auth before allocation; bad signature consumes nothing.
        key = self.config.keys.get(client_id)
        if key is None:
            return Result(Decision.REJECT_AUTH, reason="auth")
        expected = sign(key, client_id, nonce, float(timestamp), payload)
        if not hmac.compare_digest(expected, bytes(signature)):
            return Result(Decision.REJECT_AUTH, reason="auth")

        now = self._clock()
        payload_hash = hashlib.sha256(payload).digest()
        with self._lock:
            if not self._available or self._conn is None:
                return Result(Decision.REJECT_DEPENDENCY, reason="dependency")
            try:
                # Purge/transition on every authenticated path, incl.
                # stale/future rejects below.
                self._purge_locked(now)
                if timestamp < now - self.config.max_past_seconds:
                    return Result(Decision.REJECT_STALE, reason="stale")
                if timestamp > now + self.config.max_future_seconds:
                    return Result(Decision.REJECT_FUTURE, reason="future")
                # Replay/hold BEFORE quota/capacity/backlog.
                row = self._row_locked(client_id, nonce)
                if row is not None:
                    return self._existing_result(row, payload_hash)
                if payment_id is not None:
                    clash = self._conn.execute(
                        "SELECT client_id, nonce, state FROM replay_records"
                        " WHERE payment_id=?", (payment_id,)).fetchone()
                    if clash is not None:
                        return Result(Decision.REJECT_PAYLOAD_MISMATCH,
                                      clash[2], payment_id,
                                      reason="payment_id_conflict")
                block = self._capacity_block_locked(now, client_id)
                if block is not None:
                    return block
                assigned = payment_id or uuid.uuid4().hex
                self._fault_hook("before_pending_commit")
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    # Admission fence, checked inside the insert
                    # transaction: rollback_control engages the
                    # fence in its own write transaction before
                    # counting the queue, so this insert either
                    # commits first (PENDING counted, rollback
                    # refuses/drains) or sees the fence (held, no
                    # allocation). No check-then-launch window.
                    if self._fence_engaged_locked():
                        self._conn.execute("ROLLBACK")
                        return Result(
                            Decision.REJECT_DEPENDENCY, STATE_UNKNOWN,
                            reason="authorizations_paused_admission_fence")

                    self._conn.execute(
                        "INSERT INTO replay_records VALUES"
                        " (?,?,?,?,'PENDING',?,?,?,?,NULL,NULL)",
                        (client_id, nonce, payload_hash, assigned, now,
                         now + self.config.retention_seconds,
                         now + self.config.handler_deadline_seconds, None))
                    self._conn.execute("COMMIT")
                except sqlite3.IntegrityError:
                    self._conn.execute("ROLLBACK")
                    # Cross-process race: the winner's row is the record.
                    row = self._row_locked(client_id, nonce)
                    if row is not None:
                        return self._existing_result(row, payload_hash)
                    return Result(Decision.REJECT_PAYLOAD_MISMATCH,
                                  payment_id=assigned,
                                  reason="payment_id_conflict")
                except BaseException:
                    self._conn.execute("ROLLBACK")
                    raise
            except sqlite3.Error:
                return Result(Decision.REJECT_DEPENDENCY, reason="dependency")
        self._fault_hook("after_pending_commit")
        return Result(Decision.RESERVED, STATE_PENDING, assigned,
                      reason="reserved")

    def complete(self, client_id: str, nonce: str, ok: bool = True,
                 receipt: Optional[dict] = None,
                 reason: Optional[str] = None) -> Result:
        """Persist handler outcome. Only PENDING (within deadline) can
        complete; a late completion does NOT clear UNKNOWN -- only a
        recorded operator resolution does."""
        now = self._clock()
        receipt_json = None
        if receipt is not None:
            try:
                receipt_json = json.dumps(receipt)
            except (TypeError, ValueError):
                receipt_json = None
            if receipt_json is not None and \
                    len(receipt_json.encode()) > MAX_RECEIPT_BYTES:
                receipt_json = None
        with self._lock:
            if not self._available or self._conn is None:
                return Result(Decision.REJECT_DEPENDENCY, STATE_PENDING,
                              reason="dependency")
            try:
                self._transition_overdue_locked(now)
                row = self._row_locked(client_id, nonce)
                if row is None:
                    return Result(Decision.REJECT_INVALID,
                                  reason="unknown_identity")
                if row[2] != STATE_PENDING:
                    # UNKNOWN stays held; terminal stays receipt-only.
                    result = self._existing_result(row, row[0])
                    return result
                final = STATE_COMMITTED_LOCAL if ok else STATE_FAILED
                final_reason = reason or ("committed_local" if ok
                                          else "handler_failed_burned")
                self._conn.execute(
                    "UPDATE replay_records SET state=?, resolved_at=?,"
                    " reason=?, receipt_json=? WHERE client_id=? AND nonce=?"
                    " AND state='PENDING'",
                    (final, now, final_reason, receipt_json,
                     client_id, nonce))
            except sqlite3.Error:
                return Result(Decision.REJECT_DEPENDENCY, STATE_PENDING,
                              reason="dependency")
        if not ok:
            return Result(Decision.HANDLER_FAILED_BURNED, STATE_FAILED,
                          row[1], reason=final_reason, receipt=receipt)
        return Result(Decision.ADMITTED, STATE_COMMITTED_LOCAL, row[1],
                      reason=final_reason, instruction="authorize_once",
                      receipt=receipt)

    def admit(self, client_id: str, nonce: str, timestamp: float,
              payload: bytes, signature,
              handler: Optional[Callable[[], object]] = None,
              payment_id: Optional[str] = None) -> Result:
        """Reserve durably, run handler (lock released), persist outcome.

        Handler return: True/None -> COMMITTED_LOCAL; False or raise ->
        FAILED burned; dict may carry ``ok``, ``reason``, ``receipt``.
        With no handler this is admission-only and completes as
        COMMITTED_LOCAL (the caller asserts there is no handler work);
        use reserve()/complete() for explicit two-phase PENDING.
        """
        reserved = self.reserve(client_id, nonce, timestamp, payload,
                                signature, payment_id=payment_id)
        if reserved.decision is not Decision.RESERVED:
            return reserved
        if handler is None:
            return self.complete(client_id, nonce, ok=True)
        ok, reason, receipt = True, None, None
        try:
            outcome = handler()
            if isinstance(outcome, dict):
                ok = outcome.get("ok", True) is not False
                reason = outcome.get("reason")
                receipt = outcome.get("receipt")
            elif outcome is False:
                ok = False
        except Exception:
            ok = False
        self._fault_hook("after_handler")
        return self.complete(client_id, nonce, ok=ok, receipt=receipt,
                             reason=reason)

    # -- old-path / cross-path support ----------------------------------
    def hold_status(self, client_id: str, nonce: str,
                    payload: Optional[bytes] = None) -> Optional[Result]:
        """Existing record for (client, nonce), or None if none.

        Used by the flag-off (old) ingress path, which must enforce
        PENDING/UNKNOWN holds and receipt-only retries identically.
        A dependency failure returns a REJECT_DEPENDENCY result (hold),
        never None. Caller must authenticate before revealing detail.
        """
        now = self._clock()
        with self._lock:
            if not self._available or self._conn is None:
                return Result(Decision.REJECT_DEPENDENCY,
                              STATE_UNKNOWN, reason="dependency")
            try:
                self._transition_overdue_locked(now)
                row = self._row_locked(client_id, nonce)
            except sqlite3.Error:
                return Result(Decision.REJECT_DEPENDENCY,
                              STATE_UNKNOWN, reason="dependency")
        if row is None:
            return None
        payload_hash = (hashlib.sha256(payload).digest()
                        if payload is not None else row[0])
        return self._existing_result(row, payload_hash)

    def unresolved_count(self) -> Optional[int]:
        """PENDING+UNKNOWN count; None if the store is unavailable
        (callers must treat None as unresolved -- fail closed)."""
        now = self._clock()
        with self._lock:
            if not self._available or self._conn is None:
                return None
            try:
                self._transition_overdue_locked(now)
                return self._conn.execute(
                    "SELECT COUNT(*) FROM replay_records"
                    " WHERE state IN ('PENDING','UNKNOWN')").fetchone()[0]
            except sqlite3.Error:
                return None

    def check_new_admission(self, client_id: str) -> Optional[Result]:
        """Capacity/backlog block for a NEW admission, or None.
        No allocation. Used by the old path when a hold store exists."""
        now = self._clock()
        with self._lock:
            if not self._available or self._conn is None:
                return Result(Decision.REJECT_DEPENDENCY,
                              reason="dependency")
            try:
                self._purge_locked(now)
                if self._fence_engaged_locked():
                    return Result(
                        Decision.REJECT_DEPENDENCY, STATE_UNKNOWN,
                        reason="authorizations_paused_admission_fence")
                return self._capacity_block_locked(now, client_id)
            except sqlite3.Error:
                return Result(Decision.REJECT_DEPENDENCY,
                              reason="dependency")

    def record_external(self, client_id: str, nonce: str, payload: bytes,
                        payment_id: str, state: str,
                        receipt: Optional[dict] = None,
                        reason: Optional[str] = None) -> Result:
        """Record a terminal outcome decided by the old ingress path
        (already authenticated there), so cross-path retries are
        receipt-only with the same payment_id. Never overwrites an
        existing record."""
        if state not in TERMINAL_STATES:
            return Result(Decision.REJECT_INVALID, reason="invalid_state")
        now = self._clock()
        payload_hash = hashlib.sha256(payload).digest()
        receipt_json = None
        if receipt is not None:
            try:
                receipt_json = json.dumps(receipt)
            except (TypeError, ValueError):
                receipt_json = None
        with self._lock:
            if not self._available or self._conn is None:
                return Result(Decision.REJECT_DEPENDENCY, reason="dependency")
            try:
                self._transition_overdue_locked(now)
                row = self._row_locked(client_id, nonce)
                if row is not None:
                    return self._existing_result(row, payload_hash)
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    self._conn.execute(
                        "INSERT INTO replay_records VALUES"
                        " (?,?,?,?,?,?,?,?,?,?,?)",
                        (client_id, nonce, payload_hash, payment_id, state,
                         now, now + self.config.retention_seconds,
                         now + self.config.handler_deadline_seconds, now,
                         reason or state.lower(), receipt_json))
                    self._conn.execute("COMMIT")
                except sqlite3.IntegrityError:
                    self._conn.execute("ROLLBACK")
                    row = self._row_locked(client_id, nonce)
                    if row is not None:
                        return self._existing_result(row, payload_hash)
                    return Result(Decision.REJECT_PAYLOAD_MISMATCH,
                                  payment_id=payment_id,
                                  reason="payment_id_conflict")
                except BaseException:
                    self._conn.execute("ROLLBACK")
                    raise
            except sqlite3.Error:
                return Result(Decision.REJECT_DEPENDENCY, reason="dependency")
        instruction = ("authorize_once" if state == STATE_COMMITTED_LOCAL
                       else "none")
        return Result(Decision.ADMITTED if state == STATE_COMMITTED_LOCAL
                      else Decision.HANDLER_FAILED_BURNED,
                      state, payment_id, reason=reason or state.lower(),
                      instruction=instruction, receipt=receipt)

    # -- reconciliation ---------------------------------------------------
    def reconcile(self, client_id: str, nonce: str,
                  evidence: Optional[Evidence] = None) -> Result:
        """Read API: recorded state + payment_id + receipt instruction.

        Evidence is classified and reported, but reconcile never
        clears a hold -- only a recorded operator resolution does.
        An unavailable store reads as UNKNOWN (absence is not proof).
        """
        evidence_state = classify_evidence(evidence) \
            if evidence is not None else None
        now = self._clock()
        with self._lock:
            if not self._available or self._conn is None:
                return Result(Decision.HELD_UNKNOWN, STATE_UNKNOWN,
                              reason="reconciliation_required",
                              evidence_state=evidence_state)
            try:
                self._transition_overdue_locked(now)
                row = self._row_locked(client_id, nonce)
            except sqlite3.Error:
                return Result(Decision.HELD_UNKNOWN, STATE_UNKNOWN,
                              reason="reconciliation_required",
                              evidence_state=evidence_state)
        if row is None:
            return Result(Decision.REJECT_INVALID, "NOT_FOUND",
                          reason="unknown_identity",
                          evidence_state=evidence_state)
        result = self._existing_result(row, row[0])
        result.evidence_state = evidence_state
        return result

    def resolve(self, client_id: str, nonce: str, operator_id: str,
                decision: str, evidence_ref: str, reason: str,
                evidence: Optional[Evidence] = None) -> Result:
        """Recorded operator resolution of an UNKNOWN (or supersession
        of a prior resolution). Append-only; see module docstring.

        Raises PermissionError for a non-allowlisted / self-resolving
        operator, ValueError for a missing evidence reference/reason,
        unknown decision/identity, evidence that does not classify to
        the claimed state, or a state that cannot be resolved.
        """
        if not operator_id or operator_id not in \
                set(self.config.operator_allowlist):
            raise PermissionError("operator not on allowlist")
        if operator_id == client_id:
            raise PermissionError("client self-resolution rejected")
        if not evidence_ref or not str(evidence_ref).strip():
            raise ValueError("evidence reference is mandatory")
        if not reason or not str(reason).strip():
            raise ValueError("reason is mandatory")
        if decision not in RESOLUTION_DECISIONS:
            raise ValueError(f"unknown resolution decision: {decision!r}")
        target = RESOLUTION_DECISIONS[decision]
        evidence_state = classify_evidence(evidence)
        if evidence_state != target:
            raise ValueError(
                f"evidence classifies as {evidence_state}, not {target};"
                " absence/unavailable/conflicting evidence stays UNKNOWN")
        now = self._clock()
        with self._lock:
            if not self._available or self._conn is None:
                raise RuntimeError("replay store unavailable; hold persists")
            try:
                self._transition_overdue_locked(now)
                row = self._row_locked(client_id, nonce)
                if row is None:
                    raise ValueError("unknown identity")
                prev_state, payment_id = row[2], row[1]
                if prev_state == STATE_PENDING:
                    raise ValueError(
                        "PENDING within handler deadline; not resolvable yet")
                if prev_state == STATE_FAILED:
                    raise ValueError("FAILED is a recorded outcome, burned")
                if {prev_state, target} == {STATE_EXECUTED_DOWNSTREAM,
                                            STATE_NOT_EXECUTED} or \
                        (prev_state == STATE_COMMITTED_LOCAL
                         and target == STATE_NOT_EXECUTED):
                    raise ValueError(
                        "resolution conflicts with recorded state;"
                        " supersede via REMAINS_UNKNOWN with conflicting"
                        " evidence first")
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    self._conn.execute(
                        "INSERT INTO replay_resolutions"
                        " (client_id, nonce, payment_id, operator_id,"
                        "  decision, prev_state, new_state, evidence_state,"
                        "  evidence_ref, reason, created_at)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (client_id, nonce, payment_id, operator_id, decision,
                         prev_state, target, evidence_state, evidence_ref,
                         reason, now))
                    self._conn.execute(
                        "UPDATE replay_records SET state=?, resolved_at=?,"
                        " reason=? WHERE client_id=? AND nonce=?",
                        (target,
                         None if target == STATE_UNKNOWN else now,
                         f"operator_resolution:{decision}",
                         client_id, nonce))
                    self._conn.execute("COMMIT")
                except BaseException:
                    self._conn.execute("ROLLBACK")
                    raise
            except sqlite3.Error as exc:
                raise RuntimeError(
                    "replay store failure; hold persists") from exc
        instruction = ("none_retrieval" if target in
                       (STATE_COMMITTED_LOCAL, STATE_EXECUTED_DOWNSTREAM)
                       else "none")
        decision_enum = (Decision.HELD_UNKNOWN if target == STATE_UNKNOWN
                         else Decision.REJECT_REPLAY)
        return Result(decision_enum, target, payment_id,
                      reason=f"operator_resolution:{decision}",
                      instruction=instruction,
                      evidence_state=evidence_state)

    def resolutions(self, client_id: str, nonce: str) -> List[dict]:
        """Append-only resolution history, oldest first."""
        with self._lock:
            if not self._available or self._conn is None:
                return []
            rows = self._conn.execute(
                "SELECT operator_id, decision, prev_state, new_state,"
                " evidence_state, evidence_ref, reason, created_at,"
                " payment_id FROM replay_resolutions"
                " WHERE client_id=? AND nonce=? ORDER BY id",
                (client_id, nonce)).fetchall()
        keys = ("operator_id", "decision", "prev_state", "new_state",
                "evidence_state", "evidence_ref", "reason", "created_at",
                "payment_id")
        return [dict(zip(keys, row)) for row in rows]

    # -- inspection / ops -------------------------------------------------
    def purge(self) -> dict:
        now = self._clock()
        with self._lock:
            if not self._available or self._conn is None:
                return {"transitioned_unknown": 0, "purged": 0}
            return self._purge_locked(now)

    def row_count(self) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM replay_records").fetchone()[0]

    def state_of(self, client_id: str, nonce: str) -> Optional[str]:
        now = self._clock()
        with self._lock:
            if not self._available or self._conn is None:
                return None
            self._transition_overdue_locked(now)
            row = self._row_locked(client_id, nonce)
            return row[2] if row else None

    def payment_id_of(self, client_id: str, nonce: str) -> Optional[str]:
        with self._lock:
            if not self._available or self._conn is None:
                return None
            row = self._row_locked(client_id, nonce)
            return row[1] if row else None

    def worst_case_tombstone_bytes(self) -> int:
        """Stated bound: reserved unresolved bound x estimated row size.
        Storage is bounded by admission refusal, never by dropping a
        hold. Resolutions add one small row per operator action."""
        return self.config.max_unresolved_entries * ESTIMATED_ROW_BYTES

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
            self._available = False
