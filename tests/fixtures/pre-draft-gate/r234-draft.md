<!-- Fixture: the r234 Exponent draft as written (r235 status header stripped). The pre-draft gate MUST fail this draft: reachable sequence asserted in prose without per-step pins, duplicate check admits the audit PDFs were not read, no verdict line. -->

# Existing yield positions are credited vault emissions from index zero in `earn_emissions`, ignoring the emission's `initial_index`

Severity: Medium (program tier $10,000). The bounty page publishes
no severity definitions; its stated focus is "the prevention of fund
loss, incorrect accounting, or protocol behavior that deviates from
intended design". Staged emission balances are overstated for every
yield position that already held YT when an emission was added, and
`collect_emission` pays the staged amount from the emission escrow.

## Summary

When a cold admin adds a vault emission, the program records the SY
program's current emission index as the emission's `initial_index`.
A yield position that already holds YT has no tracker for the new
emission, and the tracker created for it starts at index zero
instead of `initial_index`. Its first earnings update therefore
credits the full historical index, including the portion that
accrued before the emission existed in the vault.

## Impact

Over-credit per existing position equals
`initial_index * sy_balance` at its first earnings update after the
emission is added, where `sy_balance` is the position's
SY-equivalent balance. In the reproduction below, a position with
balance 1,000,000 is staged 600,000 where 100,000 was earned since
the emission was added: 500,000 excess, five times the earned
amount on top. The excess is claimable through `collect_emission`, subject to the
SY program honouring the robot account's claim; where staged totals
exceed the claimable amount, early claimants are paid and later
claims fail. Live amounts are unquantified — not measured.

## Affected code

Repository `exponent-finance/exponent-core`, commit
`8a429680adfae32d74b4e4a3757730d0727b3a1a` (2026-10-13).
`programs/exponent_core/src/state/yield_token_position.rs:134-144`
(`ensure_trackers`), `:121-131` (`earn_emissions`);
`programs/exponent_core/src/state/vault.rs:436-450`
(`Vault::add_emission`), `:557-592` (`EmissionInfo`);
`programs/exponent_core/src/utils/math.rs:4-13`
(`calc_share_value`);
`programs/exponent_core/src/instructions/vault/collect_emission.rs:97-123`.

## Root cause

`EmissionInfo::new` sets `initial_index`, `last_seen_index`, and
`final_index` to the SY index observed in `add_emission`
(vault.rs:583-585), and the field comment states the initial index
tracks "the first claimable index for yield positions after an
emission has been added" (vault.rs:559-560). Nothing reads
`initial_index` afterwards. `ensure_trackers` pushes a missing
tracker with `last_seen_index = Number::ZERO`
(yield_token_position.rs:139), and `earn_emissions` credits
`calc_share_value(0, final_index, sy_balance)`
(yield_token_position.rs:126), which is `final_index * sy_balance`
floored (math.rs:9-12). The interest tracker has a zero guard
(yield_token_position.rs:213-217); the emission path has none.
Positions created after the emission are not affected, because
`deposit_yt` stages earnings before increasing the YT balance, so
their tracker is seeded at the then-current index with a zero
balance.

## Proof of concept

Pure-logic reproduction of the three functions above, exact decimal
indexes, run 2026-12-15:

```text
sy_balance                 = 1000000
initial_index (add)        = 0.50
final_index (first earn)   = 0.60
existing position staged   = 600000
intended from initial_idx  = 100000
over-credit                = 500000 (5.0x the intended amount on top)
new-position control       = 100000
PASS: existing position is credited from index 0, not from initial_index
```

Sequence: position holds YT with no tracker for the new emission;
`add_emission` records `initial_index = 0.50`; the index rises to
0.60; any earnings update (`stage_yt_yield`, `deposit_yt`,
`withdraw_yt`, `collect_interest`) creates the tracker at zero and
stages 600,000; `collect_emission` then claims and transfers the
staged amount less the fee. The attached script simulates the
accounting functions only and does not execute the program.

## Remediation

Seed a missing tracker at the emission's `initial_index`:
in `ensure_trackers`, push
`YieldTokenTracker::new(vault.emissions[index].initial_index, 0)`
instead of `Number::ZERO` (yield_token_position.rs:139). Already-staged balances need a separate correction.

## References

Duplicate check, 2026-12-15: audit reports listed for
`exponent_core` in the repository README (OtterSec, Offside Labs
Oct 2024, Certora Jun 2025) and the docs audit table (Sec3
Nov 2025 latest for core). The report PDFs were not read in this
pass, so a prior report of this exact flaw is not ruled out.
`initial_index` has no reader anywhere in the published source
(searched 2026-12-15), which is the defect itself.

## Not checked

Deployed bytecode against this source (README names deployed
commit `f78b6818e8445b47b113abdf435f018ef1e4a8d6`, which is not the
published commit above; no verifiable build was run). SY program
behaviour on over-claim. Live vault state and amounts. Other
Exponent programs.
