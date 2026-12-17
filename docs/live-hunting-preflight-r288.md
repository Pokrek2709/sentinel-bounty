# Live-hunting pre-flight gate (round 288, 2026-12-17)

Round 7 of the r282–r290 experienced-hunter adaptation sequence.
Local lab only: no target contacted, no login, no hunting, no
submit, no scanner, no X. This round builds the mechanical gate a
future live session must pass; it runs no session.

## The gap

Round 239's `validatePreflightGate`
(`docs/web2-evidence-fp11-r239.md`,
`docs/web2-hunting-checklist-v1.md` §1/§9) is fail-closed over
session mechanics — scope read live within 24h, two enrolled own
accounts, blackout, kill switch, rate budget, stop triggers, the
user's word. Its weak joint is two booleans:
`safeHarborRecorded` and `automatedToolsRuleRecorded` say a
wording was written down somewhere. They do not say what the
wording is, whether it permits the planned method, or whether
the program states a rule at all. A program silent on
automated/AI assistance and a program explicitly permitting it
both tick the same box — and silence is exactly the posture that
keeps the Maxy active-API surface and the Bullpen/WhiteBIT/Flexa
watchlist parked pending an explicit user risk decision.

## The gate

`src/analysis/live-hunting-preflight.js`
(`evaluateLiveHuntingPreflight(record, nowIso)`) + CLI
`scripts/live-hunting-preflight.cjs --input <record.json>
[--now <iso>] [--json]` (exit 0 only on `go`). Pure, zero
network. Hunting is allowed only when **every** gate passes;
each gate reports pass/fail with its reasons, so a rejection
names exactly which written rule is missing or prohibiting —
the input a user risk decision needs, not a bare no-go.

1. **verbatim-rules** — the program's written rules verified
   verbatim on six dimensions: `scope`, `own-accounts`,
   `rate-limit`, `scanner-dos`, `safe-harbor`, `automated-ai`.
   Each dimension is `explicit-compliant` (rule stated, planned
   method complies), `explicit-prohibits-plan` (rule stated, it
   forbids the planned method — no-go by the program's own
   words), or `unknown` (not stated / not found / not read —
   **rejected: unwritten is unknown, unknown is rejected, never
   passed; absence of a prohibition is not permission**). An
   explicit claim must carry the verbatim `quote`, a `source`
   pin, and a `readAt` within 24h — explicitness without the
   words is not explicit. The planned method is cross-checked:
   an automated/AI-assisted session needs `automated-ai`
   explicit-compliant, and a scanner/DoS/load-testing or
   third-party-accounts/data plan is rejected outright whatever
   the program page says — program permission does not expand
   our own rules.
2. **scope** — in-scope assets enumerated, out-of-scope list
   checked, verification fresh (≤24h).
3. **enroll-own-accounts** — at least two distinct own accounts
   enrolled and confirmed (`enrolled` + `ownAccount` +
   `confirmedAt` each); a non-own enrolled account rejects.
   Where the program states a required KYC tier
   (`requiredKycTier`), every account's tier must be known and
   met — unknown tier is rejected, not assumed met.
4. **rate-budget** — written budget (numeric or explicit manual
   pace); where the program states a numeric limit, the budget
   must be numeric and must not exceed it.
5. **stop-conditions** — the three r239 triggers stated
   explicitly (`third-party-data`, `instability`,
   `scope-ambiguity`) plus a stated `stopAction`.
6. **sibling-ledger** — the planned sibling set enumerated
   before the first request (seed + expected ids + relation per
   entry; omission and padding fail, seed never its own
   sibling) — the r225/r239 ledger discipline moved to
   pre-flight, so the sibling pass is planned, not improvised
   after a finding.
7. **session-readiness** — the r239 `validatePreflightGate`
   folded in unchanged (blackout windows, kill switch, user's
   word, freshness). Its two booleans are **derived** from the
   verbatim record, so a ticked `safeHarborRecorded: true` in
   the input cannot override an `unknown` dimension.

A `go` authorizes nothing by itself: the user's word for the
round is a gate input, not an output, and fee-charging submits
still need their own word.

## Discriminative fixtures

`tests/fixtures/live-preflight-cases-r288.json` — synthetic
records shaped like the named programs' rule postures from round
docs; quotes are fixture wording, **not** verbatim program text.

| Fixture | Posture | Verdict |
|---|---|---|
| hookdeck-like | all six dimensions explicit-compliant, enrolled own accounts, numeric budget under stated limit | **go** |
| ticko-like | explicit complete rules, testnet-shaped | **go** |
| maxxing-like | explicit complete rules, stated manual pace | **go** |
| maxy-api-like | safe harbor not explicit, automated/AI not stated (everything else in order) | **no-go** — `rules.safe-harbor: unknown`, `rules.automated-ai: unknown`, method needs explicit permission |
| bullpen-like | production, automated/AI not stated, KYC tier 1 vs required 2 | **no-go** — `rules.automated-ai: unknown`, both accounts below required KYC tier |

15 tests (`tests/live-hunting-preflight.test.js`): the three
passes; both grey rejections with per-gate reasons (and the
Maxy-shaped rejection proven to be the missing written rules,
not session mechanics); each single dimension flipped to
`unknown` rejects naming that dimension; a dimension absent from
the record is unknown; explicit-without-quote/source rejects;
explicit prohibition rejects; stale read rejects; scanner/DoS/
third-party plans reject even under explicit-compliant rules;
enroll failures (one account, non-own, duplicate, unknown KYC
tier); over-limit and manual-only-vs-numeric-limit budgets;
missing stop trigger/action; sibling omission/padding/absent;
blackout and missing user word via the folded r239 gate; ticked
r239 booleans cannot override unknown; CLI exit codes.

## Honest limits

- The gate judges the **record**, not the program page: a quote
  pasted wrongly passes as explicit. The quote + source pin +
  24h freshness make the claim checkable and short-lived; they
  do not verify it. Reading the page live and transcribing
  honestly remains the operator's act.
- Fixtures are shaped postures, not the programs' current
  wording. A real pre-flight re-reads the live page that day;
  Hookdeck/Ticko/MAXXING passing here means their *shape* (rules
  stated explicitly) is the pass shape, not that any of them is
  cleared today — blackout, enroll state, and the user's word
  are per-session facts.
- `unknown` rejecting is a policy choice, stated plainly: it
  makes grey programs (Maxy API, Bullpen) un-huntable by this
  gate until either the program states the rule or the user
  makes an explicit risk decision outside the gate. The gate
  never converts silence into consent, and a risk decision
  taken against a no-go should be recorded as exactly that.
