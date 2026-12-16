# SumerAvera Protocol (SVP) - Empirical Verification Report

## Core Architecture Metrics
* **Protocol Engine:** Zero-Trust Gate 1 Ingress & Sovereign Inquest Engine
* **Cryptography:** Constant-Time HMAC-SHA256 with 65s TTL Nonce Cache Replay Protection
* **Storage Layer:** Tamper-Evident SQLite WAL Chain-Hash Ledger
* **Formal Verification:** TLA+ State Machine Compliance (2,222 operational steps)

## Empirical Benchmark Results (10,000-Iteration Stress Test)
* **Execution Throughput:** ~1,025.80 verifications/sec
* **ALLOW State Handling:** Validated exact invariant matches
* **INQUIRE State Handling:** 6,667 uncertainty challenge loops triggered successfully
* **DROP State Handling:** 3,333 drift / hard violations rejected
* **Adversarial Replay Test:** 100% interception rate (Second-pass replay attempts returned `DROP`)

*Verified locally on standard Linux/Crostini edge workspace.*

## Replay gate v3 verification (2026-12-16, review branch)

`tests/test_replay_gate_v3.py` (25 tests, both repos) asserts
acceptance A1–A13 with A3'/A4'/A6' revised: kill-between-commits
subprocess (SIGKILL before PENDING / after PENDING / after handler),
UNKNOWN surviving retention expiry + restart, only recorded
resolution clearing, old-path hold enforcement for PENDING and
UNKNOWN, simulated non-enforcing binary pausing all authorizations,
actual-rollback preflight (`rollback_control.py`) refusing to
launch a legacy binary while UNKNOWN is unresolved and
engaging the authorization-pause sentinel enforced in every
mode, admission fencing (fence engaged before queue check, held
through launch, in-flight/PENDING drain, explicit fence-active
read-back confirmation before launch authorization, release only
verifiably empty AND handoff-verified -- record or operator
attestation, empty queue alone proving neither, exclusive
handoff-token ownership refusing concurrent release between
authorization and launch, failed fence engagement on a
readable store failing closed), mixed-evidence A6 (unavailable required source +
disposition claim = UNKNOWN),
resolution allowlist/evidence-ref enforcement, evidence-state
matrix (absence = UNKNOWN), tombstone and reserved-unresolved
bounds failing closed without dropping holds, receipt-only retries
in every state, cross-path payment identity both directions,
append-only resolution audit, saturation legit rejection measured
20/20 at cap 10, and flag-default-off with no silent fallback.
Not claimed: exactly-once execution, multi-process quota/cap
exactness, processor/downstream behavior, production cap sizing.
