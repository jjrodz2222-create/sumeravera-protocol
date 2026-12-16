# SumerAvera ingress gates

Three gates, in order, on both ingress paths (`POST /verify` and
`/ws/ingress` via Gate 1). A packet must clear each gate in turn; a
gate that stops it ends the journey there.

## Gate 1 -- ingress integrity

What it checks: the packet is REAL. HMAC-SHA256 signature over the
canonical `nonce:timestamp:payload` frame, replay rejection (nonce
store), timestamp within 65s past / 5s future of now. Fail-closed
without a provisioned secret (>= 32 bytes).

Where it lives: `edge_guardian.py` (EdgeTelemetryGuardian) for the
socket path; the same bounds and checks in `sumeravera_core.py` for
the HTTP path. Both paths share the check order; see
`sumeravera_core._screen_ingress_packet`.

Tiers: STABLE (200, fresh <= 5s), REBALANCING (202, drifted 5-65s),
QUARANTINE (403, integrity failure). STABLE and drifted REBALANCING
are appended to the hash-chained state ledger; QUARANTINE is not.

## Gate 2 -- exact identity

What it checks: the PROVIDER named in the claim is excluded from
billing, by exact match against the HHS-OIG LEIE (see WATCHLIST.md).
Runs after signature verification and before the nonce is recorded,
so an excluded packet never consumes a nonce and never reaches the
ledger.

Exact keys (all normalized by `watchlist.py`):

  * NPI -- `provider_npi` in the claim.
  * Person -- (`provider_lastname`, `provider_firstname`,
    `provider_dob`), with a ZIP rule: when the claim also carries
    `provider_zip`, the 4-field key must match; when the 3-field key
    matches but the claim's ZIP differs from every LEIE ZIP for that
    key, the packet is NOT excluded -- it goes to Gate 3 as REVIEW
    (same name and birth date, different address). When the LEIE
    rows for the key carry no ZIP, there is nothing to contradict the
    claim and the 3-field match excludes.
  * Business -- (`provider_busname`, `provider_state`), with legal
    suffixes (INC, LLC, CORP, LTD, CO) and punctuation stripped.

Verdict: EXCLUDED. `POST /verify` returns 401; Gate 1 returns
QUARANTINE (403), reason `identity_excluded`. A claim with no
identity fields at all is not screened -- it proceeds on its
integrity merits.

## Gate 3 -- fuzzy identity (secondary review)

What it checks: NEAR-matches against the LEIE name index, by
deterministic rules only (see `gates.py`). Fuzzy NEVER excludes --
REVIEW only.

  * F1 -- LASTNAME+FIRSTNAME exact, DOB differs in exactly one digit.
  * F2 -- LASTNAME+DOB exact, and FIRSTNAME is a prefix (2+ chars)
    of the listed first name or vice versa, or the first initial
    matches while the rest differs.
  * F3 -- FIRSTNAME+DOB exact, and LASTNAME has a difflib ratio
    >= 0.85 against a listed last name (and is not exact).
  * F4 -- STATE exact, and the normalized BUSNAME has a difflib
    ratio >= 0.85 against a listed business name in that state (and
    is not exact).

Performance: fuzzy is blocked, never a full scan. Rules F1-F3 look up
candidates by DOB; F4 looks up candidates by STATE. A DOB or a state
holds only a handful of listed names. Fuzzy runs only after Gate 2
is CLEAR, and only when the claim carries identity fields.

Verdict: REVIEW. `POST /verify` returns 202 ("held for secondary
review"); Gate 1 returns REBALANCING (202), action
`HELD_FOR_REVIEW`, reason `identity_review`. A held packet is NOT
appended to the ledger on either path -- unlike drifted REBALANCING,
which is staged and recorded. REVIEW counts as NOT verified, so
`verify_ingress_packet` returns False for it.

## Verdicts and tier mapping

| Verdict  | Meaning | POST /verify | Gate 1 |
|---|---|---|---|
| CLEAR    | No identity match (or screening off) | 200 + ledger entry | STABLE / REBALANCING by drift, ledger entry |
| EXCLUDED | Exact identity match, or integrity failure (reason says which) | 401 | QUARANTINE (403) |
| REVIEW   | Near-match, or screening / ledger data unavailable, held for secondary review | 202, no ledger entry | REBALANCING (202), no ledger entry |

EXCLUDED covers both identity exclusion and integrity failure; the
reason string distinguishes them (`npi_excluded`, `name_exact`,
`bad_signature`, `replay`, `stale_timestamp`, ...). REVIEW reasons
are `fuzzy_dob_typo`, `fuzzy_firstname_prefix`,
`fuzzy_firstname_initial`, `fuzzy_lastname_similar`,
`fuzzy_busname_similar`, `name_zip_mismatch`,
`screening_unavailable`, and `ledger_unavailable`.

## Design rules

  * Identity never weakens integrity. Gates 2 and 3 run after
    signature verification; a packet that fails Gate 1 never reaches
    them.
  * Fuzzy never excludes. A near-match can be a typo by the excluded
    provider or a different person who happens to share a name and a
    near-identical birth date. The protocol cannot tell those apart,
    so it holds the packet for a human (or a downstream review queue)
    instead of silently dropping a legitimate claim.
  * Unconfigured is unavailable, not off. With no list files
    configured, or a configured list file that cannot be read or
    loads zero entries, the screening data is UNAVAILABLE and a
    claim carrying identity that component would have screened is
    HELD (REVIEW / "screening_unavailable"), never cleared
    (fail-closed, 2026-12-09, Historical Fraud Replay 001). Screening
    is off only by explicit choice (``Watchlist.disabled()``). A
    component with no configured path is off -- one component can be
    on while the other is off -- but data that was configured and
    then went away is a failure, not an off-state. Likewise a
    verification with no ledger connection and no explicit no-ledger
    mode is HELD (REVIEW / "ledger_unavailable"), never verified
    without a trail.
  * One source of truth for the check order.
    `sumeravera_core._screen_ingress_packet` runs the full sequence
    (window -> key -> HMAC -> identity -> ledger availability ->
    replay check -> atomic nonce claim -> ledger append by the claim
    holder only -> claim commit);
    `verify_ingress_packet` (boolean) and `screen_ingress_packet`
    (verdict) are thin wrappers over it, so the two can never drift
    apart. `screen_ingress_packet` lives in `sumeravera_core.py`
    rather than `gates.py` because it needs the HMAC/nonce/ledger
    primitives that live there; `gates.py` holds only the
    identity-screening verdicts (Gate 2 exact via
    `watchlist.screen_exact`, Gate 3 fuzzy).
  * One authorization, one committed record. The nonce claim is an
    atomic INSERT taken before the ledger append: exactly one
    concurrent presentation of a nonce wins it and appends; every
    other presentation is rejected as a replay before appending, and
    the rejected attempt is recorded in the separate
    `rejected_attempts` audit in the nonce store -- never as an
    entry in the verification ledger. If the append fails, the claim
    is released and the packet can be re-presented. Process death
    between claim and commit leaves the nonce blocked until the
    300s prune: fail-closed, at an availability cost for that one
    nonce (2026-12-11).
  * A held packet never enters the verified ledger. REVIEW is
    verified=False on both paths, including Gate 1's REBALANCING
    tier for REVIEW (which records no ledger entry, unlike drifted
    REBALANCING). One ordering consequence remains on the Gate 1
    path: the guardian consumes the nonce during verification before
    the identity check runs, so a held or quarantined packet's nonce
    IS consumed there (unlike POST /verify). The packet still never
    reaches the ledger either way.

## Idempotent retry — one permanent ID per payment (2026-12-12)

A retry retrieves the original decision; it never makes a second
one. The nonce is the permanent payment ID (`payment_id` on every
core receipt, including POST /verify). The claim binds the ID to
the exact packet (SHA-256 over device, nonce, timestamp, payload,
stored on the nonce row and in the ledger entry). The ledger entry
is the durable authorization record; the receipt
(`ledger_seq`/`ledger_hash`) is read back from it.

- Same ID, same packet, committed entry exists (lost ack): CLEAR
  `idempotent_retrieval`, `retrieved=True`, original
  seq/hash, NO new ledger entry, NO new authorization. The
  retrieval is audited in `rejected_attempts` as
  `idempotent_retrieval` so it never reads as a second
  authorization.
- Same ID, claimed but no committed entry (crash window, commit
  outcome unknown): REVIEW `reconciliation_required`, held until
  an operator reconciles it. Never a fresh authorization to
  clear the uncertainty; never EXCLUDED-as-fraud.
- Same ID, different packet: EXCLUDED `replay_payload_mismatch`,
  no receipt, audited. A captured ID cannot retrieve another
  payment's decision.
- Processor carry-through: if a separate processor actually moves
  the money, the same payment ID must be carried to it as its
  idempotency key. A ledger recording one authorization does not,
  by itself, guarantee only one transfer; the guarantee holds
  only when every downstream instruction is deduplicated on the
  same permanent ID.

### Durable payment identity (2026-12-12)

Payment identity outlives the 300s nonce cache. The cache
(`seen_nonces`) is only the short-window replay layer and is
pruned; two permanent records are not:

- `payment_identities` (nonce store, never pruned): one row per
  payment ID ever claimed, with packet binding and
  claimed/committed state, written in the same transaction as the
  claim. A known-failed append releases it (the identity is
  genuinely unused); a crash does not.
- `state_ledger.payment_id` under a UNIQUE index: the ledger
  itself refuses a second committed entry for one payment ID,
  whatever path appends it. Non-payment entries keep
  `payment_id` NULL and are unaffected. Pre-existing ledgers are
  migrated (column added, payment IDs backfilled from payloads);
  if history already holds two entries for one payment ID,
  initialization fails closed for operator reconciliation rather
  than dropping the guarantee.

So after the cache prunes: an aged committed identity retrieves
its original receipt (same packet) or rejects
(`replay_payload_mismatch`, different packet); an aged
claimed-unknown identity holds REVIEW `reconciliation_required`.
An older or uncertain identity never re-authorizes as new.

### Read-only receipt contract (2026-12-12)

A retrieved receipt is read-only evidence of the original
decision, not a new payment instruction. This is
machine-readable on every receipt (`ScreeningResult` and the
POST /verify response): `instruction="authorize_once"` appears
only on the original CLEAR that wrote the ledger entry;
`instruction="none_retrieval"` (with `retrieved=True`) marks a
retrieved receipt; every non-CLEAR verdict carries
`instruction="none"`. Consumers and processors must key on
`payment_id` and treat a retrieval as no new instruction.
Processor behavior is unverified; the tests stop at the ledger,
and actual money movement is not claimed.

## Replay gate v3 — admission + reconciliation (2026-12-16, review branch)

Behind env `SUMERAVERA_REPLAY_GATE_V3` (default off). Flag on, Gate 1
admission runs through `replay_gate.ReplayGate`: per-client HMAC
verified before any allocation, identity `(client_id, nonce)` only
(timestamp signed, never identity), payload-hash bound, durable
PENDING committed before screening/ledger, replay/hold check before
quota/capacity, hard cap + per-client quota with no unexpired
eviction, handler failure burns the nonce (`FAILED`). Flag off is
the old guardian path plus the same durable hold check whenever a
hold store is present (injected gate or existing
`SUMERAVERA_REPLAY_GATE_DB` file); with no store, old behavior is
unchanged. A simulated non-enforcing rollback binary
(`SUMERAVERA_REPLAY_SIMULATE_NON_ENFORCING_BINARY=1`) pauses all new
authorizations while any PENDING/UNKNOWN is unresolved — but that
simulation is new code, not rollback evidence. Actual rollback is
gated independently by `rollback_control.py preflight` with
admission fencing: it FIRST engages the fence (pause sentinel
Gate 1 checks in every mode, plus the `replay_admission_fence`
row in the hold store, in a write transaction), then drains
in-flight admissions (old-path in-flight registrations, PENDING
reservations) up to a bounded timeout, and authorizes launching
the rollback binary (`--exec`) only at zero PENDING/UNKNOWN and
zero in-flight -- with the fence STILL engaged through the
launch, so no admission can slip between the queue-empty check
and the binary handoff (a new PENDING insert checks the fence
inside its own transaction; old-path admissions register
in-flight atomically before authorizing). Otherwise (unresolved
holds, drain timeout, missing/unreadable store) it refuses and
never launches the command. Launch authorization also requires
explicit read-back confirmation that the block is ACTIVE (fence
row engaged=1 AND sentinel present) immediately before
authorizing -- an empty queue alone proves neither, and an
unconfirmed fence refuses (`fence_not_confirmed`). Release
clears fence+sentinel only when the queue is verifiably empty,
nothing is in flight (checked and cleared in one transaction),
AND the handoff is verified -- the handoff record written by
`preflight --exec` on exit 0, or explicit operator attestation
(`release --handoff-confirmed`); without verification release
refuses (`handoff_not_verified`), and a consumed handoff record
is removed.  Serialized lifecycle (DI Dec 16): idle -> claimed -> launching
-> launched/failed, transitions atomic in the store. Release and
duplicate preflight/launch are refused during 'launching' even for
the token holder; token is not printed before subprocess launch.
A crash leaving 'launching' persisted blocks release until
`recover --outcome-confirmed` with the token attests the outcome
known (lifecycle -> failed, fence stays engaged), then verified
release may proceed.
Handoff ownership is exclusive: preflight claims the
fence with a one-time token (only its SHA-256 hash is stored);
release while owned requires that token (`release
--handoff-token`, printed by preflight) or the post-launch
handoff record carrying its hash, checked inside the clearing
transaction -- a concurrent release between authorization and
launch without the token refuses
(`handoff_ownership_mismatch`), and a second preflight cannot
steal ownership (`handoff_already_owned`). Engagement is
fail-closed everywhere: a failed fence engagement (including a
write failure on a readable store) is reported as failure and
preflight refuses before drain -- an empty queue never
authorizes launch. Every decision is logged with operator
attribution.

PENDING past its handler deadline becomes UNKNOWN: a tombstone
retained past retention expiry until a recorded operator resolution
clears it — expiry/time alone never clears, purge never deletes a
hold. Evidence states are `COMMITTED_LOCAL` (ledger row; local only),
`EXECUTED_DOWNSTREAM` (processor/consumer receipt), `NOT_EXECUTED`
(affirmative evidence only — aborted-before-effect record or FINAL
processor attestation of no such payment_id), and `UNKNOWN`; absent,
unavailable, or conflicting evidence is UNKNOWN, never
non-execution — including mixed evidence: a required source marked
unavailable alongside any disposition claim (ledger, receipt,
affirmative record, final attestation) stays UNKNOWN, enforced by
the classifier itself. Resolution requires an allowlisted operator (no
client self-resolution), a mandatory evidence reference and reason,
and evidence classifying to the claimed state; it is append-only
(supersede-only). Retries in either mode are receipt-only/held,
never re-execute, and keep the one durable `payment_id` assigned at
reservation. Reserved unresolved bound (default 1,000 PENDING+UNKNOWN,
1,000 UNKNOWN tombstones) fails new admissions closed with
`reconciliation_backlog` rather than dropping a hold; worst-case
tombstone storage at defaults is 1,000 × ~512 B ≈ 512,000 B plus one
small row per resolution. Saturation legit rejection is total while
full (measured 20/20 at cap 10 in tests); cap sizing needs a measured
legitimate rate. Limits: at-most-once handler, single-process
quota/cap counting, Sybil capacity fill bounded not prevented, no
key rotation/revocation, cross-DB seam mitigated by tombstone +
ledger `payment_id` UNIQUE, not atomic. Acceptance A1–A13:
`tests/test_replay_gate_v3.py`.
