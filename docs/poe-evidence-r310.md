# POE level + kutipan evidence verbatim + retest (round 310, 17 Dec 2026)

Round 3 of the r308–r313 ARTEX / Decepticon / ARTEX-Ultra
idea-adoption sequence approved by the user 17 Dec 2026
("Adopsi ke skill sentinel bounty"). Local lab only: no target
contacted, no login/submit/scanner/X, no transaction.

## What was adopted, what was rejected

Adopted as an idea only, reimplemented from scratch (no AGPL
code copied): a proof-of-exploitation (POE) level ladder for
claims, evidence quotes checked mechanically verbatim against
their source, and a retest status that can retire a claim.
Rejected and NOT implemented: installing
ARTEX/Decepticon/ARTEX-Ultra/Phantom32; copying AGPL code;
offensive C2 / lateral-movement / privilege-escalation chains;
Kali scanners; MITM browser-session capture; wireless/hardware
attacks; paid LLM APIs.

## Why

r299 receipts hash evidence files and r300 falsifies claims by
blind replay, but neither grades how proven a claim is, checks
that a quoted line actually appears in the source it cites, or
records what a later retest found. A paraphrased "quote", an
asserted-but-unreproduced effect, and a since-fixed bug all
read the same in prose.

## The ladder

`src/analysis/poe-evidence.js` + CLI `scripts/poe-evidence.cjs`
(exit 0 valid at stated level, 1 invalid, 2 usage/IO).
Requirements are cumulative and fail-closed — every shortfall
is a named error, never a silent downgrade:

1. `asserted` — stated, nothing checked;
2. `observed` — at least one verbatim quote with a source pin,
   checked mechanically against the pinned source text;
3. `lab-reproduced` — plus a valid r299 evidence receipt whose
   claimId matches;
4. `lab-effect-proven` — plus r300 falsifier verdict
   `survived`;
5. `field-confirmed` — plus a read-only field pin
   (address/block/doc ref).

`confirmed` means mechanically valid at `lab-reproduced` or
above and not retired by retest. `checkVerbatimQuote` is exact
substring matching; whitespace-normalised matching only when
the quote record declares it, and the mode is reported.
Ellipsis markers (`[...]`) fail: a quote with a hole is not
verbatim, split it into separate quotes.

## Retest

`recordRetest` appends `{status, evidencePin, at, by}` to the
claim (input untouched, history append-only and in date
order; a retest without an evidence pin throws). Statuses:
`still-reproducible`, `fixed`, `cannot-confirm`. A latest
retest of `fixed` or `cannot-confirm` retires the claim —
`confirmed` becomes false until a newer retest says
`still-reproducible`; a `fixed` → `still-reproducible`
transition is flagged `regression: true`, not hidden.

## Validation and limits

9 new tests: exact/normalised quote modes, paraphrase and
ellipsis failure, cumulative ladder shortfalls, receipt
claimId agreement, falsifier/field-pin requirements, retest
retire/restore/regression, evidence-less and out-of-order
retests fail closed, CLI exit codes. Limits: the ladder grades
recorded proof, it does not create proof — `field-confirmed`
still depends on the operator's read-only pin being honest,
and quote checking proves the line exists in the supplied
source text, not that the supplied text is the deployed
source (that is the r184–r191 scope-completeness procedure).
Lab/synthetic fixtures only this round.
