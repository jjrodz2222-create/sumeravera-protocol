import os
import sys
import threading
import time
import hmac
import hashlib
import sqlite3
from typing import Optional
from fastapi import FastAPI, HTTPException, Header, Request

app = FastAPI(title="SumerAvera Core Engine", version="2.5.0")

# 1. Enforce Key Configuration
# Fail closed: the service refuses to start without a provisioned key.
# There is no fallback secret. Set SUMERAVERA_SECRET_KEY in the environment
# of the machine that runs this process; never commit a key value.
PRIMARY_KEY = os.environ.get("SUMERAVERA_SECRET_KEY")
if not PRIMARY_KEY:
    raise RuntimeError(
        "CRITICAL: SUMERAVERA_SECRET_KEY environment variable is not set. "
        "SumerAvera Core refuses to start without a provisioned key."
    )

SHARED_SECRET = PRIMARY_KEY.encode("utf-8")
NONCE_EXPIRY_SECONDS = 300

# Skew bounds for POST /verify, matching the edge guardian (65s past /
# 5s future). The old symmetric 300s window let drifted packets through
# POST /verify that Gate 1 would only stage as REBALANCING; the
# 2026-11-20 live demo showed 5 drifted fraud items accepted on this
# path. NONCE_EXPIRY_SECONDS above is now only the nonce-store
# retention used by prune_expired_nonces, not the verify window.
MAX_PAST_SKEW_SECONDS = 65.0
MAX_FUTURE_SKEW_SECONDS = 5.0

# Identity screening (watchlist.py + gates.py): excluded-provider
# check, additive on top of integrity verification. Imported here;
# both modules import only stdlib, so there is no import cycle.
# screen_ingress_packet lives in THIS module (not gates.py) because it
# needs the HMAC/nonce/ledger primitives that live here; gates.py
# holds only the identity-screening verdicts (Gate 2 exact + Gate 3
# fuzzy). See GATES.md.
from gates import ScreeningResult, screen_identity
from watchlist import get_default_watchlist

# 2. Device Identity Keyring
# A node key exists in the keyring only when its env var is set explicitly.
# A device that presents an unknown device_id is rejected; a node never
# silently falls back to the primary key.
DEVICE_KEYRING = {
    device_id: os.environ[env_var].encode("utf-8")
    for device_id, env_var in (
        ("node_alpha_01", "KEY_NODE_ALPHA"),
        ("node_beta_02", "KEY_NODE_BETA"),
    )
    if os.environ.get(env_var)
}

# 3. Persistent SQLite Nonce Engine (Survives Restarts)
# One connection per thread: a sqlite3 connection must never be shared
# across threads. check_same_thread=False only disables the thread check;
# it does not make the connection thread-safe, and concurrent use
# interleaves transaction state and corrupts writes. Each thread opens its
# own connection lazily on first use, in WAL mode (like the ledger) with an
# explicit auto-checkpoint policy, so concurrent writers serialize on the
# write lock instead of interleaving. The FastAPI /verify endpoint runs on
# the event-loop thread, so it simply gets that thread's connection.
# A writer that loses a race for the write lock retries with bounded
# exponential backoff; only a true duplicate nonce (IntegrityError) is a
# replay.
DB_PATH = "nonce_cache.db"
WAL_AUTOCHECKPOINT_PAGES = 1000
BUSY_TIMEOUT_MS = 5000
_NONCE_MAX_ATTEMPTS = 10

_nonce_local = threading.local()


def _is_busy(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _backoff(attempt: int) -> float:
    return min(0.05, 0.001 * (2 ** attempt))


def _get_nonce_conn():
    """Return the calling thread's nonce-store connection, opened on first
    use. A stored connection that was closed by its owner is reopened."""
    conn = getattr(_nonce_local, "conn", None)
    if conn is not None:
        try:
            conn.execute("SELECT 1")
        except sqlite3.ProgrammingError:
            conn = None
    if conn is None:
        # Same setup race as local_ledger.get_connection: several threads
        # opening their nonce connection at once can collide on the
        # journal-mode change, so busy_timeout goes first and the whole
        # open retries on busy.
        last_exc = None
        for attempt in range(_NONCE_MAX_ATTEMPTS):
            conn = sqlite3.connect(DB_PATH)
            try:
                conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS};")
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.execute("PRAGMA synchronous = NORMAL;")
                conn.execute(f"PRAGMA wal_autocheckpoint = {WAL_AUTOCHECKPOINT_PAGES};")
                with conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS seen_nonces (
                            nonce TEXT PRIMARY KEY,
                            timestamp REAL,
                            state TEXT NOT NULL DEFAULT 'committed'
                        )
                    """)
                    # Migration for nonce stores created before the
                    # claim/commit states existed (2026-12-11): rows
                    # already present were registered after a ledger
                    # append, so 'committed' is the correct reading.
                    cols = [r[1] for r in conn.execute("PRAGMA table_info(seen_nonces)")]
                    if "state" not in cols:
                        conn.execute(
                            "ALTER TABLE seen_nonces ADD COLUMN "
                            "state TEXT NOT NULL DEFAULT 'committed'"
                        )
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_timestamp ON seen_nonces(timestamp)")
                    # Separate audit for rejected duplicate attempts
                    # (2026-12-11): a rejected presentation is recorded
                    # here, never in the verification ledger, so the
                    # ledger holds exactly one committed entry per
                    # accepted authorization.
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS rejected_attempts (
                            nonce TEXT,
                            attempt_timestamp REAL,
                            reason TEXT
                        )
                    """)
                break
            except sqlite3.OperationalError as e:
                last_exc = e
                try:
                    conn.close()
                except Exception:
                    pass
                if _is_busy(e) and attempt < _NONCE_MAX_ATTEMPTS - 1:
                    time.sleep(_backoff(attempt))
                    continue
                raise
        else:
            raise last_exc
        _nonce_local.conn = conn
    return conn


def prune_expired_nonces(now: float):
    cutoff = now - NONCE_EXPIRY_SECONDS
    try:
        with _get_nonce_conn() as conn:
            conn.execute("DELETE FROM seen_nonces WHERE timestamp < ?", (cutoff,))
    except sqlite3.OperationalError:
        # Best-effort maintenance: a prune that loses a race with another
        # writer must not fail the verification it precedes. A stale nonce
        # left behind is still rejected by the timestamp check, and the
        # next prune retries.
        pass


def register_nonce(nonce: str, timestamp: float) -> bool:
    """Register a nonce directly as committed. Kept for API
    compatibility; _screen_ingress_packet itself now goes through
    claim_nonce/commit_nonce_claim so that exactly one concurrent
    presentation appends to the ledger (2026-12-11)."""
    prune_expired_nonces(timestamp)
    for attempt in range(_NONCE_MAX_ATTEMPTS):
        try:
            with _get_nonce_conn() as conn:
                conn.execute("INSERT INTO seen_nonces (nonce, timestamp, state) VALUES (?, ?, 'committed')", (nonce, timestamp))
            return True
        except sqlite3.IntegrityError:
            return False  # Nonce collision / Replay attack
        except sqlite3.OperationalError as e:
            if _is_busy(e) and attempt < _NONCE_MAX_ATTEMPTS - 1:
                time.sleep(_backoff(attempt))
                continue
            raise
    return False


def claim_nonce(nonce: str, timestamp: float) -> bool:
    """Atomically claim a nonce before the ledger append (2026-12-11).

    The INSERT is the claim: exactly one concurrent presentation of a
    nonce wins it; every other presentation gets False (IntegrityError)
    and must be rejected WITHOUT appending to the ledger. The winner
    appends its ledger entry and then commit_nonce_claim()s; if the
    append fails it release_nonce_claim()s so the packet can be
    re-presented. Crash window, named honestly: process death after a
    successful claim and before append/commit leaves a 'claimed' row
    that blocks this one nonce until the 300s prune. That is
    fail-closed -- no duplicate authorization, no duplicate ledger
    entry -- at an availability cost for that nonce only. Raises
    sqlite3.OperationalError when the nonce store itself is
    unavailable after retries: an unavailable store must never read
    as a duplicate."""
    prune_expired_nonces(timestamp)
    last_exc = None
    for attempt in range(_NONCE_MAX_ATTEMPTS):
        try:
            with _get_nonce_conn() as conn:
                conn.execute(
                    "INSERT INTO seen_nonces (nonce, timestamp, state) "
                    "VALUES (?, ?, 'claimed')",
                    (nonce, timestamp),
                )
            return True
        except sqlite3.IntegrityError:
            return False  # Another presentation holds this nonce
        except sqlite3.OperationalError as e:
            last_exc = e
            if _is_busy(e) and attempt < _NONCE_MAX_ATTEMPTS - 1:
                time.sleep(_backoff(attempt))
                continue
            raise
    raise last_exc


def release_nonce_claim(nonce: str):
    """Release an uncommitted claim after a failed ledger append, so
    the packet keeps its nonce and can be re-presented. Only a
    'claimed' row is ever deleted; a committed nonce is never
    released. If the release itself ultimately fails, the claimed row
    still blocks the nonce until the prune -- fail-closed -- and the
    original LedgerError is what propagates to the caller."""
    for attempt in range(_NONCE_MAX_ATTEMPTS):
        try:
            with _get_nonce_conn() as conn:
                conn.execute(
                    "DELETE FROM seen_nonces WHERE nonce = ? AND state = 'claimed'",
                    (nonce,),
                )
            return
        except sqlite3.OperationalError as e:
            if _is_busy(e) and attempt < _NONCE_MAX_ATTEMPTS - 1:
                time.sleep(_backoff(attempt))
                continue
            return  # claimed row blocks until prune; fail-closed


def commit_nonce_claim(nonce: str):
    """Mark a claimed nonce committed after its ledger entry is
    written (or immediately, in explicit no-ledger mode). Best-effort:
    the packet is already verified and recorded, so a failure here
    must not fail it -- the 'claimed' row still blocks replay exactly
    as a committed row does, and the prune clears it on the same
    schedule. The state column distinguishes crash windows, not
    authorization."""
    for attempt in range(_NONCE_MAX_ATTEMPTS):
        try:
            with _get_nonce_conn() as conn:
                conn.execute(
                    "UPDATE seen_nonces SET state = 'committed' "
                    "WHERE nonce = ? AND state = 'claimed'",
                    (nonce,),
                )
            return
        except sqlite3.OperationalError as e:
            if _is_busy(e) and attempt < _NONCE_MAX_ATTEMPTS - 1:
                time.sleep(_backoff(attempt))
                continue
            return


def record_rejected_attempt(nonce: str, reason: str):
    """Record a rejected duplicate presentation in the separate
    rejected-attempts audit (2026-12-11). Rejected attempts are
    recorded as rejected, in their own table -- never as entries in
    the verification ledger, which holds exactly one committed entry
    per accepted authorization. Best-effort: the EXCLUDED verdict
    never depends on this audit write succeeding."""
    for attempt in range(_NONCE_MAX_ATTEMPTS):
        try:
            with _get_nonce_conn() as conn:
                conn.execute(
                    "INSERT INTO rejected_attempts "
                    "(nonce, attempt_timestamp, reason) VALUES (?, ?, ?)",
                    (nonce, time.time(), reason),
                )
            return
        except sqlite3.OperationalError as e:
            if _is_busy(e) and attempt < _NONCE_MAX_ATTEMPTS - 1:
                time.sleep(_backoff(attempt))
                continue
            return

class LedgerError(Exception):
    """The state-ledger append failed for a verified packet. Raised
    (wrapping the underlying storage error) instead of returning a
    verdict, so the caller can tell a ledger failure apart from a
    nonce-store failure: a packet whose record cannot be committed
    keeps its nonce and can be re-presented (fail-closed, 2026-12-09,
    Historical Fraud Replay 001)."""


def is_nonce_registered(nonce: str) -> bool:
    """True when the nonce is already in the store (a replay), without
    recording anything. The read-only replay check: _screen_ingress_packet
    runs this BEFORE claiming the nonce, so a sequential replay is
    rejected without touching the ledger. A 'claimed' row counts the
    same as a 'committed' one -- another presentation is already
    holding this nonce. Expired nonces are pruned first, matching
    claim_nonce. Raises sqlite3.OperationalError when the nonce store
    itself is unavailable."""
    prune_expired_nonces(time.time())
    with _get_nonce_conn() as conn:
        row = conn.execute(
            "SELECT 1 FROM seen_nonces WHERE nonce = ?", (nonce,)
        ).fetchone()
        return row is not None

# 4. State ledger wiring
# A verified ingress is recorded in the hash-chained state ledger
# (local_ledger.py). The ledger connection is opened lazily on first use,
# one per thread (a sqlite3 connection must never be shared across
# threads), so importing this module never touches a ledger file. The
# database path comes from SUMERAVERA_LEDGER_DB (default "ledger.db");
# ledger files are covered by .gitignore (*.db).
LEDGER_DB_PATH = os.environ.get("SUMERAVERA_LEDGER_DB", "ledger.db")
_ledger_local = threading.local()


def get_ledger_connection():
    """Open (on first use by the calling thread) and return the calling
    thread's state-ledger connection, initialized. A stored connection
    that was closed by its owner is reopened."""
    conn = getattr(_ledger_local, "conn", None)
    if conn is not None:
        try:
            conn.execute("SELECT 1")
        except sqlite3.ProgrammingError:
            conn = None
    if conn is None:
        import local_ledger

        conn = local_ledger.get_connection(LEDGER_DB_PATH)
        local_ledger.initialize_ledger(conn)
        _ledger_local.conn = conn
    return conn


def _record_verified_ingress(ledger_conn, nonce: str, timestamp: float, device_id: Optional[str]):
    """Append one verified-ingress entry; returns (sequence_id, entry_hash)."""
    import local_ledger

    return local_ledger.append_state_entry(
        ledger_conn,
        {
            "event": "ingress_verified",
            "nonce": nonce,
            "timestamp": timestamp,
            "device_id": device_id,
        },
    )


def _screen_ingress_packet(payload: bytes, signature: str, nonce: str, timestamp: float, device_id: Optional[str] = None, ledger_conn=None, watchlist=None, allow_no_ledger: bool = False) -> ScreeningResult:
    """Verify one ingress packet and return the full screening result.

    The single source of truth for the check order; both
    verify_ingress_packet (boolean) and screen_ingress_packet
    (verdict) are thin wrappers over this function, so the two can
    never drift apart.

    Order of checks: time window (65s past / 5s future, matching the
    edge guardian) -> device/key resolution -> HMAC signature (before
    the nonce is recorded) -> identity screening (Gates 2 and 3; an
    EXCLUDED or REVIEW packet does NOT consume its nonce) -> ledger
    availability (a verified packet must be recorded; no ledger and
    no explicit no-ledger mode HELDs the packet) -> replay check
    (read-only: a nonce already in the store is a replay and gets no
    ledger entry) -> atomic nonce claim (exactly one concurrent
    presentation of a nonce wins the claim; every other presentation
    is rejected BEFORE any ledger append, so one accepted
    authorization always has exactly one committed ledger entry, and
    rejected duplicate attempts are recorded in the separate
    rejected-attempts audit, never in the verification ledger) ->
    ledger append (claim holder only; on failure the claim is
    released and the packet keeps its nonce and can be
    re-presented) -> claim commit.

    Crash window, named honestly: process death after a successful
    claim and before append/commit leaves a 'claimed' row blocking
    that one nonce until the 300s prune. Fail-closed -- no duplicate
    authorization, no duplicate ledger entry -- at an availability
    cost for that nonce only.

    Verdicts: "CLEAR" (verified=True; nonce consumed, ledger entry
    written and its sequence/hash carried on the result, unless the
    caller explicitly chose no-ledger mode), "EXCLUDED" (integrity
    failure or an exact identity match; the reason string says
    which), "REVIEW" (fuzzy identity match, exact name with a
    mismatched ZIP, screening data unavailable, or ledger
    unavailable; held for secondary review). EXCLUDED and REVIEW
    are both verified=False -- a held or rejected packet never
    enters the verified ledger. If the ledger append raises, the
    failure is wrapped as LedgerError and propagates (the packet was
    verified and its nonce is unconsumed, so the failure must not be
    silently reported as a rejection).

    ``ledger_conn`` is a sqlite3 connection to the state ledger.
    When it is None, the packet is HELD (REVIEW /
    "ledger_unavailable") UNLESS ``allow_no_ledger`` is True: the
    caller then explicitly declares that no ledger record will be
    made for this verification, and that declaration is the record
    of the choice -- there is no silent no-trail verification.
    Callers that record the ledger themselves (POST /verify) pass
    their connection in instead of deferring the record. On this
    branch there is no hold-record store: the REVIEW verdict itself
    is the hold (HTTP 202, verified=False, nonce unconsumed, no
    ledger entry), exactly as for an identity REVIEW.

    ``watchlist`` is a watchlist.Watchlist instance; None means "use
    the process default" (SUMERAVERA_WATCHLIST_PATH /
    SUMERAVERA_WATCHLIST_NAMES_PATH or watchlist.txt /
    watchlist-names.txt in the working directory). Screening is off
    only by explicit choice: pass watchlist.Watchlist.disabled().
    An unconfigured or unreadable list is unavailable (fail-closed):
    identity the claim carries is HELD, never cleared."""
    now = time.time()

    # Time Drift Check: asymmetric skew bounds, matching the edge
    # guardian. A packet 100s old is rejected here, as it is at Gate 1.
    if (now - timestamp) > MAX_PAST_SKEW_SECONDS:
        return ScreeningResult("EXCLUDED", "stale_timestamp")
    if (timestamp - now) > MAX_FUTURE_SKEW_SECONDS:
        return ScreeningResult("EXCLUDED", "future_timestamp")

    # Key Resolution: an unknown device_id is rejected outright; a node never
    # falls back to the shared secret.
    if device_id is not None and device_id not in DEVICE_KEYRING:
        return ScreeningResult("EXCLUDED", "unknown_device")
    secret = DEVICE_KEYRING.get(device_id, SHARED_SECRET) if device_id else SHARED_SECRET

    # HMAC-SHA256 Constant-Time Verification.
    # The signature is verified BEFORE the nonce is recorded: a packet with a
    # bad signature must never consume a nonce or leave a mark in the store.
    message = f"{nonce}:{int(timestamp)}:".encode("utf-8") + payload
    expected_sig = hmac.new(secret, message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, signature):
        return ScreeningResult("EXCLUDED", "bad_signature")

    # Identity screening (Gates 2 and 3): an excluded provider, or a
    # near-match held for review. Runs after integrity, before the
    # nonce is recorded, so a rejected or held packet keeps its nonce
    # (like a bad signature) and can be re-presented if the provider
    # leaves the list or the review clears it. When screening is off
    # by explicit choice this step is a no-op and verification is
    # unchanged; when the screening data is unavailable the claim is
    # HELD, never cleared (fail-closed).
    wl = watchlist if watchlist is not None else get_default_watchlist()
    identity = screen_identity(payload, wl)
    if identity.verdict != "CLEAR":
        return identity

    # Ledger availability: a verified packet must be recorded in the
    # hash-chained ledger. When no ledger connection is given and the
    # caller has not explicitly chosen no-ledger mode, the packet is
    # HELD (REVIEW), never verified without a trail. This runs after
    # identity screening (an excluded or held packet needs no ledger
    # entry) and before the nonce is consumed, so a held packet can
    # be re-presented once a ledger is available. No hold record is
    # created: main has no hold-record store, and the REVIEW verdict
    # is itself the hold (verified=False, no ledger entry, nonce
    # unconsumed), as for an identity REVIEW.
    if ledger_conn is None and not allow_no_ledger:
        return ScreeningResult("REVIEW", "ledger_unavailable")

    # Replay check (read-only): a nonce already in the store --
    # claimed or committed -- is a replay. It gets no ledger entry;
    # the rejected attempt is recorded in the separate
    # rejected-attempts audit, never in the verification ledger.
    if is_nonce_registered(nonce):
        record_rejected_attempt(nonce, "replay")
        return ScreeningResult("EXCLUDED", "replay")

    # Atomic nonce claim: exactly one concurrent presentation of this
    # nonce wins the claim INSERT; every other presentation is a
    # duplicate and is rejected here, BEFORE any ledger append, so
    # the ledger can never hold two entries for one authorization
    # (2026-12-11; the previous append-then-register order let the
    # race loser append an entry for a packet it then rejected).
    if not claim_nonce(nonce, timestamp):
        record_rejected_attempt(nonce, "duplicate_nonce")
        return ScreeningResult("EXCLUDED", "replay")

    # Ledger: the claim holder -- and only the claim holder -- appends
    # the verified entry. If the append fails, the claim is released
    # so the packet keeps its nonce and can be re-presented, and the
    # failure propagates as LedgerError.
    ledger_seq = None
    ledger_hash = None
    if ledger_conn is not None:
        try:
            ledger_seq, ledger_hash = _record_verified_ingress(
                ledger_conn, nonce, timestamp, device_id
            )
        except Exception as e:
            release_nonce_claim(nonce)
            raise LedgerError(f"ledger append failed: {e}") from e

    # Commit the claim: one accepted authorization, one committed
    # ledger entry. Best-effort -- see commit_nonce_claim.
    commit_nonce_claim(nonce)

    return ScreeningResult("CLEAR", "verified",
                           ledger_seq=ledger_seq, ledger_hash=ledger_hash)


def verify_ingress_packet(payload: bytes, signature: str, nonce: str, timestamp: float, device_id: Optional[str] = None, ledger_conn=None, watchlist=None, allow_no_ledger: bool = False) -> bool:
    """Verify one ingress packet (boolean contract, kept for existing
    callers). True only for a CLEAR packet. REVIEW counts as NOT
    verified (False) -- a held packet never enters the verified
    ledger. See _screen_ingress_packet for the check order, the
    ``watchlist`` parameter, and ``allow_no_ledger``: when no ledger
    connection is given and the caller has not explicitly chosen
    no-ledger mode, the packet is HELD (False)."""
    return _screen_ingress_packet(
        payload, signature, nonce, timestamp, device_id, ledger_conn, watchlist,
        allow_no_ledger=allow_no_ledger,
    ).verified


def screen_ingress_packet(payload: bytes, signature: str, nonce: str, timestamp: float, device_id: Optional[str] = None, ledger_conn=None, watchlist=None, allow_no_ledger: bool = False) -> ScreeningResult:
    """Verify one ingress packet and return the full screening result
    (verdict, reason, verified). POST /verify branches on this:
    CLEAR -> 200 + ledger entry, REVIEW -> 202 held for secondary
    review (no ledger entry), EXCLUDED -> 401. A CLEAR result carries
    the ledger ``ledger_seq`` / ``ledger_hash`` of the entry written,
    or None when the caller explicitly chose no-ledger mode. See
    _screen_ingress_packet for the check order and the ``watchlist``
    and ``allow_no_ledger`` parameters."""
    return _screen_ingress_packet(
        payload, signature, nonce, timestamp, device_id, ledger_conn, watchlist,
        allow_no_ledger=allow_no_ledger,
    )

@app.get("/")
def get_status():
    return {
        "protocol": "SumerAvera",
        "state": "InvariantLocked",
        "status": "active",
        "persistence": "sqlite3"
    }

@app.post("/verify")
async def verify_endpoint(
    request: Request,
    x_signature: str = Header(...),
    x_nonce: str = Header(...),
    x_timestamp: float = Header(...),
    x_device_id: Optional[str] = Header(None)
):
    body = await request.body()
    # The ledger connection is opened here and passed in, so the
    # verified ingress is recorded inside screen_ingress_packet --
    # after the atomic nonce claim, by the claim holder only. If
    # the ledger cannot be opened, or the record cannot be committed,
    # the request fails (500): the packet was verified, so claiming
    # "Committed" without a ledger entry would be a lie. A failed
    # record releases the nonce claim, so the packet can be
    # re-presented once the ledger is available again.
    try:
        ledger_conn = get_ledger_connection()
    except Exception:
        raise HTTPException(status_code=500, detail="Verified ingress could not be recorded in the state ledger")
    try:
        result = screen_ingress_packet(
            body, x_signature, x_nonce, x_timestamp, x_device_id,
            ledger_conn=ledger_conn,
        )
    except LedgerError:
        raise HTTPException(status_code=500, detail="Verified ingress could not be recorded in the state ledger")
    if result.verdict == "REVIEW":
        # Held for secondary review (Gate 3 fuzzy match, an exact
        # name with a mismatched ZIP, or screening data unavailable):
        # not verified, no ledger entry, nonce not consumed. The
        # caller may re-present after review.
        raise HTTPException(status_code=202, detail="held for secondary review")
    if result.verdict == "EXCLUDED":
        raise HTTPException(status_code=401, detail="Zero-trust invariant verification failed")

    return {
        "status": "Committed",
        "verified": True,
        "nonce": x_nonce,
        "ledger_seq": result.ledger_seq,
        "ledger_hash": result.ledger_hash,
    }
