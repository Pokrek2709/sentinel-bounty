# Governance enumeration verdict helper r254 (2026-12-16)

Round 254, first of the user-authorised r254–r260 sequence
(16 Dec 2026 15:29 WIB). Local lab only: no live target, email,
submit, X post, or transaction. No live reads were needed — the
three known cases were already pinned in the round docs, so the
helper is validated offline against recorded fixtures, exactly
the r238 deployed-vs-source pattern.

## What was built

`src/verification/governance-enumeration.js` (offline by
construction: no network, no subprocess, no fs) plus the CLI
`scripts/governance-enumeration.cjs`. Input is a recorded
enumeration JSON pinning, per deployment: proxy, implementation,
ProxyAdmin and its owner, timelock address + `delaySeconds`
(+ emergency-zero-delay), multisig kind/threshold/owner count,
role holders with holder kinds (`eoa|contract|multisig|timelock|
open|unknown`), Solana-style upgrade authority (holder, threshold,
members, `timeLockSeconds`), and initializer state
(`proxyInitialized` / `implementationLocked`, or
`not-applicable` for Solana programs) — plus the dated official
claims to judge against (`timelockDelaySeconds`, `multisig`,
`noSingleKey`, verbatim quotes, claim source).

Output is structured: overall verdict, per-deployment verdict,
pinned reasons (`{code, verdict, chain, detail}` with the actual
numbers in the detail), and a `gaps` list. `--live-plan evm|solana
<address>` prints the read-only reads a real round runs outside
the tool (EIP-1967 slots, `ProxyAdmin.owner()`, `getMinDelay()`,
`hasRole(...)` per candidate holder including `address(0)`,
Safe `getThreshold()`/`getOwners()`, initializer version/logs —
never invoking `initialize`; Solana programdata → upgrade
authority → Squads vault derivation → multisig threshold/
time_lock/members) and exits without running them. CLI exit:
0 clean/informational, 1 flagged/unverified, 2 usage/IO error.

## The verdict rule

The load-bearing distinction, taken from the three hand-derived
verdicts already in the docs, is claim-vs-configuration:

- `flagged` — a pinned value contradicts a stated claim (delay
  below the documented delay; threshold 1 or a single-EOA upgrade
  authority against a multisig/no-single-key claim; one EOA
  holding TIMELOCK_ADMIN+PROPOSER+EXECUTOR against such a claim),
  or a proxy is pinned uninitialized (a deployment flaw on its
  own, claim or no claim).
- `unverified` — a claim exists but the corresponding value was
  not pinned; fail-closed, never clean.
- `informational` — no claim contradicted, but authority is
  concentrated: one EOA over all timelock roles, 1-of-1 multisig,
  a sub-24-hour delay whose authority is concentrated or unpinned,
  emergency zero-delay, or an unlocked implementation.
- `clean` — every stated claim is met by pinned values and no
  concentration observation applies. A short delay under a genuine
  multisig (threshold ≥ 2) is not an observation; the open
  `address(0)` executor shape is not one either.

Overall verdict is the worst deployment verdict
(flagged > unverified > informational > clean). Non-essential
gaps (values nobody claimed anything about and that were not
read) are listed, never dropped and never upgraded. Malformed
enumerations (threshold above owner count, negative delay,
unknown holder kind, empty deployments) throw instead of judging.

## Known-case validation (fixtures, no network)

`tests/fixtures/governance-cases-r254.json` transcribes the three
recorded cases; `tests/governance-enumeration.test.js` (11 tests)
pins the outcomes plus dangerous twins:

- **Maxy (r229) → flagged.** Delay 0 on BNB Chain and Avalanche
  against the documented 172,800 s (two `timelock-delay-below-
  claim` reasons); Safe 1-of-1 on all five chains against the
  documented multisig/no-single-key claim (five
  `multisig-threshold-1` reasons, including the three chains
  where the delay itself is met). Unpinned proxy/initializer data
  stays in `gaps`.
- **PROM (r252/r253) → informational.** Single EOA
  `0x423545f72645811e49af907436bfbf0bc4a9a4c2` holds
  TIMELOCK_ADMIN+PROPOSER+CANCELLER+EXECUTOR on the 3,600 s L1
  timelock with emergency zero-delay, and no official claim exists
  to contradict — the same concentration with a multisig claim
  added (twin test) flags. The 86,400 s Hyperlane timelock
  deployment is clean on its own.
- **Exponent (r233, completed r236) → clean.** Squads threshold 3
  on both multisigs (3-of-5 time_lock 36,000 s; 3-of-6 time_lock
  14,400 s) matching the documented multisig claim; the short
  time_locks under a genuine multisig raise no observation.

Twins also pinned: 1-of-1 + zero delay with no claim stays
informational; claim with unpinned value is unverified;
uninitialized proxy flags alone; unlocked implementation alone is
informational while an open executor alone stays clean;
single-EOA Solana upgrade authority against a no-single-key claim
flags.

## Limits

The helper judges a recorded enumeration; it does not fetch one.
Who holds the keys behind a threshold, whether a 1-of-1 is
intentional, and pending timelock operations stay outside it, as
they were in r229/r233/r253. A `flagged` verdict is a discrepancy
candidate for the pre-draft gate, not a submittable finding by
itself — severity, duplicate search, and reachable-sequence
checks still apply. Detectors/recall/FP untouched.
