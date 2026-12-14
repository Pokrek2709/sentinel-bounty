# Web2 capability v1 (round 220)

## Purpose

Sentinel's proven capability is smart-contract audit: 59 detectors,
a labeled Solidity corpus (recall 40/40), local Foundry PoCs, and
the Track C report standard (`docs/track-c-report-standard-v1.md`).
Round 220 opens a second capability — Web2 bug-bounty hunting — as
a foundation only: design, checklist, synthetic corpus, and offline
helpers. No target was tested, enrolled, or contacted in this
round, and nothing here authorizes a hunt by itself. A hunting
round still needs the user's word, the program's own prerequisites
verified live, and the safety method below.

## What already existed (honest inventory)

- 25 static Web2 detectors (13 JS tainted, 6 Python, 6 PHP),
  measured in round 151 (`docs/recall-web-v1.md`). These scan
  source code we already hold; they are not a hunting method.
- 4 Web2 labels in `corpus/labels.json` (tainted-pickle,
  tainted-py-command-execution, tainted-php-sql-injection,
  tainted-php-command-execution) plus the TypeScript attestor
  label. These measure detectors, not hunting skill.
- The controlled wrapper: scope manager, approval gate, request
  budget, kill switch, and the single approved public-fetch path
  (`sentinel fetch`, registered target + explicit approval). Any
  future Web2 hunt runs inside those controls, not around them.

What did not exist before this round: a finding-class taxonomy for
live Web2 programs, a safe hunting method, a per-class checklist,
a Web2 report standard, and any labeled hunting corpus. That is
the gap this round fills — on paper and in fixtures, not yet in
the field.

## Finding classes targeted

The taxonomy lives in code as `FINDING_CLASSES`
(`src/web2/hunting-kit.js`) so docs, corpus, and tests cannot
drift apart silently:

| Class | Shape | Typical proof (own accounts only) |
| --- | --- | --- |
| `auth-session` | session fixation, no rotation, weak reset, token leakage | own account session before/after login or reset |
| `idor-access-control` | broken object-level / function-level authorization | account A vs account B objects, both ours |
| `ssrf` | server fetches attacker-chosen URL | own controlled endpoint receives the fetch |
| `injection` | SQL/NoSQL/command/template injection | boolean/time differential on own seeded data |
| `xss` | reflected/stored/DOM cross-site scripting | payload renders in own account's page only |
| `business-logic-funds` | negative amount, price/quantity tampering, coupon/referral abuse | balances of two own test accounts |
| `race-condition` | check-then-act not atomic (redeem, withdraw, limit) | two parallel requests, own account |
| `file-upload-path` | unrestricted upload, path traversal | own uploaded file, harmless marker content |
| `info-disclosure` | verbose errors, exposed config/backup, ID enumeration | response to own request, minimal sample |
| `rate-limit-abuse` | missing throttling on auth/OTP/expensive endpoints | small counted burst, stop at proof |

Classes deliberately not targeted: denial of service of any kind,
social engineering, physical access, credential stuffing with
third-party credentials, and anything requiring another user's
data or funds to prove.

## Safe hunting method (hard rules)

1. **Authorization first.** The program page is read live before
   any test: scope assets, out-of-scope list, enroll/registration,
   safe-harbor wording, automated-tools rule, blackout windows,
   reward bands, submit channel. A claim from social media is
   never authorization.
2. **Own accounts, own data, own funds.** Every proof uses test
   accounts we created and data we seeded. If a proof would touch
   another user's data or funds, it stops at the smallest signal
   that proves the class (e.g. status-code differential) or is
   not run at all.
3. **Smallest safe reproduction.** One request pair beats a scan.
   No network scanner, no directory brute-forcing, no load-shaped
   traffic. Rate and volume stay inside the program's stated
   limits; where none are stated, manual pace.
4. **No DoS, ever** — including "accidental" resource exhaustion
   via expensive endpoints, large uploads, or race bursts beyond
   the two-request proof.
5. **Stop conditions.** Unexpected access to real user data,
   production instability, or scope ambiguity ends the test;
   evidence is recorded and the program is told through its
   channel if its policy asks for that.
6. **Evidence discipline.** Request/response pairs are captured
   verbatim, redacted with `redactEvidence`
   (`src/web2/hunting-kit.js`), then eyeballed — redaction is a
   safety net, not a proof. Secrets never enter reports, logs, or
   external model APIs.
7. **Controls stay on.** Kill switch checked at round start;
   scope registration and approval gates apply to any fetch path;
   the user's word opens each hunting round and each submit.

## Program prerequisites (design context, verified 2026-12-14)

Two Web2 programs verified from their official pages on
2026-12-14 illustrate why prerequisites are per-program, not
generic. Neither was tested in this round.

- **Hookdeck** (`hookdeck.com/bug-bounty`): Web2 scope
  (dashboard/api/console), P1 $1,500 / P2 $1,000 / P3 $500,
  enroll toggle mandatory per testing account, submit by email,
  automated/AI assistance explicitly welcome with manual
  verification, strong safe harbor — and a blackout window
  (8 Dec 15:00 UTC to 15 Dec 15:00 UTC) during which testing is
  not authorized at all. Lesson: a blackout check is a
  pre-flight item, not a footnote.
- **Bullpen** (`docs.bullpen.fi/support/bug-bounty-program.md`):
  production Web2 scope (app + API, wallet linking, funds UX),
  Critical $10,000–$25,000 USDC, KYC possibly required at high
  tiers, submit channel inconsistent in the docs, automated
  tools not mentioned, no public testnet. Lesson: production
  funds flows raise the proof bar — own-account minimal proofs
  only, channel clarified before any submit, payout/KYC reality
  checked before investing rounds.

## Corpus

`corpus/web2-hunting/` holds the hunting corpus, separate from
`corpus/labels.json` so smart-contract recall metrics cannot move
when Web2 labels grow. Round 220 seeds it with six synthetic
fixtures (IDOR, session fixation, SSRF, negative-amount business
logic, SQL injection differential, coupon race); round 221
completes all ten taxonomy classes with stored XSS, unrestricted
upload plus path traversal, verbose-error/backup info disclosure,
and unthrottled OTP verification. Round 221 also adds two honest
negative fixtures — an HTML-encoded reflection and a login lockout
that engages after five failures — labeled
`expected-verdict: not-a-finding`, so the corpus teaches the
killed-by-evidence verdict in the two most false-positive-prone
shapes, not only flaw shapes. Every fixture is labeled
`synthetic: true` with an invented `example.test` transcript, a
control request, the checklist finding bar, and the expected
verdict; a corpus-integrity test asserts every taxonomy class has
at least one finding fixture. There is no local material of real
Web2 findings to seed from — claiming otherwise would be
inventing ground truth. Real labels enter only from our own
confirmed findings (with provenance) or clearly-licensed public
write-ups, via `validateCorpusLabel`.

## Helpers

`src/web2/hunting-kit.js` (tests:
`tests/web2-hunting-kit.test.js`): `redactEvidence` for report
pins, `validateChecklist` for the pre-submit gate in
`docs/web2-hunting-checklist-v1.md`, `validateCorpusLabel` for
corpus integrity, plus the round-224 `validateFindingGate`,
`validateScannerRun`, and `validateCoverageLedger`. Pure
functions, zero network, no detector behavior changed. Round
225 hardened `redactEvidence` (segment-based secret names,
numeric values, URL userinfo) and gave the coverage ledger an
expected-set check after the lab hunt exposed both gaps.

## Explicitly not done / not yet possible

- No live hunting has happened. The checklist's first
  validation was the round-225 synthetic local lab
  (`docs/web2-lab-validation-r225.md`): in-process deliberately
  vulnerable app, one planted flaw per class plus the two
  negative shapes and two safe siblings, two seeded own
  accounts, corpus as expected-verdict key — recall 10/10,
  false positives 0/2 negatives and 0/2 siblings, with
  redaction and coverage-ledger gaps found and fixed. That is
  a lab metric for the checklist mechanics, not field skill:
  the hunter knew the endpoint map and the flaw shapes are our
  own corpus shapes. Hookdeck-shaped hunting still waits for
  its blackout to end (15 Dec 2026 22:00 WIB) and the user's
  word.
- No scanner, crawler, or fuzzing tooling is built or approved;
  the method is manual, account-based, and small-volume by
  design.
- Production-funds programs (Bullpen-shaped) stay gated behind a
  separate user decision on risk boundaries, even after the lab
  validation.
