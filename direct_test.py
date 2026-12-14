import os
import time
import hmac
import hashlib
import uuid

# Test-only key: used only when no key is provisioned in the environment
# (CI sets SUMERAVERA_SECRET_KEY itself; see .github/workflows/verify.yml).
# This is a throwaway test value, never a real secret.
os.environ.setdefault("SUMERAVERA_SECRET_KEY", "K" * 32)

from sumeravera_core import screen_ingress_packet, SHARED_SECRET
from watchlist import Watchlist

# These checks exercise the core verify path without identity
# screening and without a ledger record. Both are explicit choices
# (fail-closed, 2026-12-09): screening off via Watchlist.disabled(),
# no ledger via allow_no_ledger=True. Neither is a silent default.
#
# Outcomes are asserted explicitly (verdict / reason / instruction /
# retrieved / payment_id) via screen_ingress_packet, not via the
# legacy boolean verify_ingress_packet: since the idempotent-retrieval
# semantics of 2026-12-12, an identical retry returns CLEAR (boolean
# True) with instruction="none_retrieval" -- it retrieves the original
# decision and is NOT a new authorization. The boolean alone cannot
# distinguish "authorize_once" from "none_retrieval", so it cannot
# express what these tests must prove. Boolean semantics are unchanged.

def _screen(payload, sig, nonce, ts):
    return screen_ingress_packet(
        payload, sig, nonce, ts,
        watchlist=Watchlist.disabled(), allow_no_ledger=True,
    )

def _sign(nonce, ts, payload):
    msg = f"{nonce}:{int(ts)}:".encode("utf-8") + payload
    return hmac.new(SHARED_SECRET, msg, hashlib.sha256).hexdigest()

def _expect(result, verdict, reason, instruction, retrieved, payment_id, label):
    actual = (
        result.verdict,
        result.reason,
        result.instruction,
        result.retrieved,
        result.payment_id,
    )
    expected = (verdict, reason, instruction, retrieved, payment_id)
    assert actual == expected, (
        f"{label} Failed: expected verdict/reason/instruction/retrieved/"
        f"payment_id={expected!r}, got {actual!r}"
    )
    # The legacy boolean contract, for the record: True only for CLEAR,
    # which includes a retrieved receipt. It is not asserted as an
    # authorization signal anywhere here.
    assert result.verified is (verdict == "CLEAR"), (
        f"{label} Failed: verified={result.verified!r} for verdict={verdict!r}"
    )

def run_tests():
    print("[*] Running SumerAvera Core Integration Tests...")

    payload = b'{"action": "state_update", "target": "edge_node_42"}'
    ts = time.time()
    # Unique per run: the first presentation must be a fresh
    # authorization even if a nonce_cache.db from an earlier run is
    # still in the working directory.
    nonce = f"test_nonce_{uuid.uuid4().hex}"
    sig = _sign(nonce, ts, payload)

    # Test 1: Valid ingress -- the one and only authorization.
    first = _screen(payload, sig, nonce, ts)
    _expect(first, "CLEAR", "verified", "authorize_once", False, nonce, "Test 1")
    print("  [PASS] Test 1: Legitimate ingress verified (authorize_once).")

    # Test 2: Identical retry (same packet, same nonce/payment ID).
    # This retrieves the original decision; it is not a replay
    # acceptance and not a second authorization.
    retry = _screen(payload, sig, nonce, ts)
    _expect(
        retry, "CLEAR", "idempotent_retrieval", "none_retrieval", True,
        nonce, "Test 2",
    )
    assert retry.payment_id == first.payment_id, (
        "Test 2 Failed: retry payment_id differs from the original"
    )
    print("  [PASS] Test 2: Identical retry retrieved original decision "
          "(none_retrieval, no new authorization).")

    # Test 3: True replay attack -- same nonce/payment ID, different
    # payload (validly signed for that payload, so the rejection is
    # the binding mismatch, not a bad signature).
    other_payload = b'{"action": "state_update", "target": "edge_node_99"}'
    other_sig = _sign(nonce, ts, other_payload)
    mismatch = _screen(other_payload, other_sig, nonce, ts)
    _expect(
        mismatch, "EXCLUDED", "replay_payload_mismatch", "none", False,
        nonce, "Test 3",
    )
    print("  [PASS] Test 3: Same payment ID with different payload "
          "rejected (replay_payload_mismatch).")

    # Test 4: Stale packet. 301s old is far beyond the 65s past-skew
    # window for new packets (MAX_PAST_SKEW_SECONDS); the age is kept
    # at 301s and labelled as what it is.
    old_ts = ts - 301
    old_nonce = f"old_nonce_{uuid.uuid4().hex}"
    old_sig = _sign(old_nonce, old_ts, payload)
    stale = _screen(payload, old_sig, old_nonce, old_ts)
    _expect(
        stale, "EXCLUDED", "stale_timestamp", "none", False,
        old_nonce, "Test 4",
    )
    print("  [PASS] Test 4: Stale timestamp (301s old, window is 65s) "
          "rejected.")

    print("[SUCCESS] All SumerAvera Core verification tests passed.")

if __name__ == "__main__":
    run_tests()
