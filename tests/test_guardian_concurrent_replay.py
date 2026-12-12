"""Concurrent replay regression for EdgeTelemetryGuardian.

Run with: python -m pytest tests/test_guardian_concurrent_replay.py -q
"""
import hashlib
import hmac
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
os.environ["SUMERAVERA_SECRET_KEY"] = "K" * 32
os.environ["SUMER_ALLOW_LEGACY_SIG"] = "0"

from edge_guardian import EdgeTelemetryGuardian


def test_same_nonce_concurrent_only_one_acceptance():
    guardian = EdgeTelemetryGuardian()
    payload = b'{"telemetry":true}'
    timestamp = int(time.time())
    nonce = "simultaneous-replay"
    signature = hmac.new(
        b"K" * 32,
        f"{nonce}:{timestamp}:".encode() + payload,
        hashlib.sha256,
    ).hexdigest()
    workers = 24
    barrier = threading.Barrier(workers)

    def verify(_):
        barrier.wait(timeout=10)
        return guardian.verify_edge_ingress(payload, signature, nonce, timestamp)

    with ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(executor.map(verify, range(workers)))
    assert results.count(True) == 1
    assert results.count(False) == workers - 1
    assert len(guardian.nonce_cache) == 1
