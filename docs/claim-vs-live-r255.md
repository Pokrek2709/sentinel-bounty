# Docs-claim vs live-state gate r255 (2026-12-16)

Round 255, second of the user-authorised r254–r260 sequence
(16 Dec 2026 15:29 WIB). Local lab only: no live target, email,
submit, X post, or transaction. No live reads were needed — the
three known cases were already pinned in the round docs, so the
gate is validated offline against recorded fixtures, the r238 /
r254 pattern.

## What was built

`src/verification/claim-vs-live.js` (offline by construction: no
network, no subprocess, no fs) plus the CLI
`scripts/claim-vs-live.cjs` (`--template` prints the pinned-claim
template; `--input claims.json [--case name]` judges a record;
exit 0 gate ok, 1 not ok, 2 usage/IO). r254 judged
claim-vs-configuration inside a governance enumeration; r255
generalises the pinning discipline to any docs claim — timelock
delay, multisig threshold, supply, fee, immutability — and
refuses to judge an unpinned one.

Each claim record pins: subject; the official claim as a verbatim
quote + source + ISO date (or `claim: null` plus a search record);
the claimed value with comparator (`at-least` / `at-most` /
`equals`) and unit; and the live/recorded reading as value +
`observedAt` time + source/method + scope. An optional
`assertedVerdict` is checked against the derived verdict.

## Verdicts and fail-closed rules

- `cocok` — pinned reading satisfies the pinned claim.
- `kontradiksi` — pinned reading violates the pinned claim, with
  both numbers present in the reason.
- `tidak-ada-klaim` — no official claim exists, proven by a pinned
  search record (sources searched + search date); the reading is
  still pinned with its time. An observation, never a discrepancy
  finding by itself.
- `unverified` — anything needed to judge is unpinned.

Overall precedence: kontradiksi > unverified > cocok >
tidak-ada-klaim (the last only when every claim is). Fail-closed,
`ok: false`: claim without verbatim quote, source, or date;
reading without value, observed-at time, or source/method;
kontradiksi asserted or implied without both numbers to compare;
asserted verdict disagreeing with the derived one;
tidak-ada-klaim without a search record — absence of a claim is
itself a claim and needs pins. `ok` means the record is completely
pinned and internally consistent, not that it is submittable.

## Integration with r254 and r237

- `claimsFromGovernanceEnumeration(input, { claimDate,
  observedAt, noClaimSearch })` adapts a recorded r254 governance
  enumeration into r255 claim records (delay at-least the
  documented seconds, threshold at-least 2 against a
  multisig/no-single-key claim, no-claim entries otherwise). r254
  inputs pin quotes and claim source but no per-claim date, so
  without a supplied `claimDate` the r255 gate fails closed to
  unverified — the adapter composes the helpers without silently
  upgrading old pins. Mapping on the recorded fixtures:
  flagged → kontradiksi, informational → tidak-ada-klaim,
  clean → cocok.
- `validateDraftWithClaimGate(draftText, claimInput)` composes
  with the r237 pre-draft gate (`src/analysis/pre-draft-gate.js`):
  a docs-vs-live discrepancy draft is submit-ready only when the
  draft passes reachable-sequence + duplicate-check +
  `Verdict: confirmed` AND the claim record is fully pinned AND
  the derived overall verdict is kontradiksi. cocok and
  tidak-ada-klaim are honest terminal states, never submit-ready.

## Known-case validation (fixtures, no network)

`tests/fixtures/claim-cases-r255.json` transcribes the three
recorded cases; `tests/claim-vs-live.test.js` (12 tests) pins the
outcomes plus dangerous twins:

- **Maxy (r229) → kontradiksi.** Documented 172,800 s (48-hour)
  timelock vs reading 0 on BNB Chain and Avalanche; documented
  no-single-key vs Safe threshold reading 1 (1-of-1, all five
  chains). Quotes, source, claim date 2026-12-14, and reading
  time 2026-12-14 all pinned.
- **PROM (r252/r253) → tidak-ada-klaim.** Reading 3,600 s with a
  single EOA over all timelock roles pinned at 2026-12-16, and a
  search record showing no official multisig/timelock claim
  exists to contradict.
- **Exponent (r233, completed r236) → cocok.** Multisig claim
  (docs updated 2026-11-24) vs Squads threshold reading 3 on both
  multisigs.

Twins also pinned: quote/source/date stripped → unverified;
reading time/source stripped → unverified; kontradiksi without
numbers → unverified; asserted kontradiksi where the numbers
match → fails; tidak-ada-klaim without a search record →
unverified; r254 adapter without claim date → unverified.

## Limits

The gate checks that pins are present and consistent, never that
a quote is truly verbatim or a reading truly correct — that stays
human review, as with the r237 gate. It does not fetch docs or
state. A pinned kontradiksi is a discrepancy candidate for the
pre-draft gate, not a submittable finding by itself: severity,
duplicate search, and reachable-sequence checks still apply.
Detectors/recall/FP untouched.
