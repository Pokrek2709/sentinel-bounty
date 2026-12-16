# Web2 deep lab validation (round 260, 2026-12-16)

Last round of the user-authorised r254–r260 sequence (16 Dec 2026
15:29 WIB). Local lab only: no live target, no hunting, no email,
no submit, no X post, no transaction, no new scope. This round
deepens the round-225 lab (`docs/web2-lab-validation-r225.md`) on
the three classes whose field proof is easiest to fake — IDOR
sibling pass across two own accounts, stored XSS, and race
condition — and runs the round-239 differential-evidence and
sibling-ledger validators (`docs/web2-evidence-fp11-r239.md`) over
every unit. Background: taxonomy and method
`docs/web2-capability-v1.md` (round 220, corpus completed round
221), per-class bars `docs/web2-hunting-checklist-v1.md`.

## Lab

- `lab/web2-lab-deep.js` — synthetic in-process app, clearly
  labeled, imitates no real target. `createDeepLab()` returns
  `handle(request)`; no socket, no DNS, no outbound network (a test
  pins the absence of `node:http/https/net/dns` and `fetch` in the
  lab and CLI source). Two seeded own accounts (A/B), invented
  objects, markers, and secrets.
- CLI: `node scripts/web2-lab-deep.cjs` prints the per-class lab
  metrics and validator status as JSON; exit 0 only when all
  validators pass, two fresh-lab runs agree unit by unit, and the
  scanner run is `verified`. Tests:
  `tests/web2-lab-deep-r260.test.js` (10 tests).
- 14 units: 7 planted flaws, 7 negative controls / safe siblings.
  Verdicts are derived from observed differentials only — the
  planted-truth key (`EXPECTED`) is the scoring key, never read by
  the derivation code, same discipline as the round-225 corpus key.

## What is deeper than round 225

1. **IDOR sibling pass, two accounts (6 units).** Seed: A reads B's
   private invoice (200 + B's private marker). Siblings checked as
   separate verdicts, not one combined bug: receipt read (vulnerable,
   same root cause), invoice **update** (A mutates B's invoice, B's
   own readback shows A's value), notes and documents
   (ownership-checked, 403 cross-account — safe siblings), and the
   public profile (cross-account 200 but `visibility: public` —
   intended-public negative; a 200 alone is not a finding). Each
   unit's proof/control pair names `objectOwnerRole: B` and is
   judged by `validateEvidencePair`; the five siblings end in a
   `validateSiblingLedger` ledger with the expected set pinned.
2. **Stored XSS that actually executes (4 units).** Round 225
   inferred execution from unencoded rendering; here the victim
   account B's rendered page is executed: inline `<script>` blocks
   and `onerror` handler attributes are extracted and run in a
   `node:vm` sandbox with a stub `window`/`document` and no
   `require`, `process`, or network (a test pins that a payload
   reaching for `require` dies). Seed: A's stored display name
   `<script>` payload sets the execution marker in B's context
   (exactly 1 execution; B's own clean profile control executes 0).
   Sibling: A's stored comment `<img onerror>` payload executes its
   handler in B's context. Safe/negative: the HTML-encoded bio
   beside the display name (encoded form present in the page, 0
   executions from it) and the encoded search reflection (0
   executions). Honest limit: a vm sandbox with a stub DOM is not a
   browser — no real DOM parsing, CSP, or cookie behaviour; what is
   proven is that the stored payload survives storage and rendering
   as executable code in the victim's page context, which is the
   part round 225 only inferred.
3. **Race with a deterministic gate (4 units).** Round 225 relied
   on an async gap; here the non-atomic redeem parks at an explicit
   gate the harness releases, so both parallel requests are provably
   parked (gate depth 2) after passing the check and before either
   marks — no timers, no scheduling luck, identical every run.
   Seed coupon and sibling gift-card both double-credit in parallel
   (200/200) while their sequential controls credit once (200 then
   409). Safe siblings: the atomic voucher (check-and-mark in one
   synchronous step; parallel pair is 200/409, gate depth 0) and the
   sequential coupon control as its own killed unit — the guard
   works in series on the very endpoint that fails in parallel.

## Result (mechanical lab metric, not field skill)

| Class | Planted | Detected (lab recall) | Negatives/safe | False positives |
| --- | --- | --- | --- | --- |
| `idor-access-control` | 3 | 3/3 | 3 | 0/3 |
| `xss` | 2 | 2/2 | 2 | 0/2 |
| `race-condition` | 2 | 2/2 | 2 | 0/2 |
| **Total** | **7** | **7/7** | **7** | **0/7** |

- All 14 proof/control evidence pairs pass `validateEvidencePair`
  (redacted transcripts scanned against every session secret of the
  run; stated differential actually shown by the captures). All
  three sibling ledgers (one per seed) pass `validateSiblingLedger`
  with expected sets pinned — omission and padding fail, pinned by
  a tampered-ledger test. Coverage ledger complete over the 14
  pinned units. Finding gate: `reportable` for the 7 confirmed,
  `kill` on `impact-proven-beyond-possible` for the 7 killed.
- Canary (B's invoice marker read through A's session) detected;
  second run on a fresh lab agrees unit by unit and per class;
  scanner run `verified`. Deterministic: fixed timestamps, explicit
  race gate, no randomness, no timers.
- These numbers measure checklist/validator mechanics against flaw
  shapes from our own corpus (`corpus/web2-hunting/`), with the
  endpoint map known in advance. They are **not** field skill and
  say nothing about recall on a real program, where flaws are less
  canonical, siblings are not enumerated for us, and a browser —
  not a vm sandbox — decides XSS execution. Lab findings remain
  unsubmittable: no live scope, severity band, duplicate search, or
  enrollment exists for them, and the pre-submit gate blocks them
  by design.

## Not checked / remaining

No live Web2 session ran in this round and none is authorised by
it; field use still needs a program's prerequisites verified live
plus the user's word per round. DOM-XSS, CSP interaction, and
browser-context execution remain unvalidated (no browser in the
lab). Race proof stays at the two-request bar — no burst tooling
was built or is approved. Detector recall/FP are untouched by this
round (lab + docs + CLI only).
