# Evidence receipt mekanis (round 299, 17 Dec 2026)

Round 2 of the r298–r301 Plumb-idea adoption sequence approved
by the user 17 Dec 2026 ("Adopsi sekarang"). Local lab only: no
target contacted, no login/submit/scanner/X.

## What was adopted, what was rejected

Adopted as an idea only, reimplemented from scratch: every
finding claim carries a mechanical evidence receipt — an
observation ID per piece of evidence plus the SHA-256 of the
evidence file — checked by the host through recomputation, not
trusted from prose. Rejected and NOT implemented: installing/
running Plumb, its 51 autonomous agents, probing or exploit
chaining against public/live targets, SSH lab access, the
closed-source RCE focus, and closed-source target acquisition.

## The receipt

`src/analysis/evidence-receipt.js` + CLI
`scripts/evidence-receipt.cjs` (validate exit 0/1/2; `--create`
builds a receipt host-side). Receipt shape:
`{ claimId, createdAt, observations: [{ observationId, path,
kind?, sha256, bytes }] }`.

`buildEvidenceReceipt(claimId, entries, {baseDir})` reads the
files and computes the hashes itself — the receipt is produced
from the evidence, not typed beside it — and aborts on a
missing file or duplicate observation ID.
`validateEvidenceReceipt(receipt, {baseDir})` fails closed on:
missing claimId, zero observations, duplicate observation IDs,
malformed (non-64-hex) SHA-256, evidence path escaping the base
directory, missing/unreadable evidence file (never skipped),
recomputed hash mismatch (file changed after issuance), and
byte-count mismatch.

## Integration with the r237 pre-draft gate

r237 judges the draft text (reachable sequence pinned, duplicate
check recorded, verdict explicit) and r256 added the prior-audit
ledger; neither checked that the evidence behind the draft
still exists unchanged. `validatePreDraftGateWithReceipt` composes
both: draft gate AND receipt must pass, and only then is
`confirmed` true. A draft passing r237 with a wrong hash, a
missing evidence file, or no receipt at all is not confirmed —
tested exactly in that shape. The plain r237 gate is unchanged
for drafts still being written; the header of
`src/analysis/pre-draft-gate.js` now points at the composed gate
as the confirmed-claim requirement. This receipt is also the
input the r300 falsifier replays against.

## Validation

7 new tests: host-built receipt validates with real hashes;
wrong hash fails though the file exists; evidence changed after
issuance fails; missing file fails closed in validate and in
build; shape failures (no claim, empty, duplicate ID, bad hash,
path escape); r237 composition (both pass → confirmed, broken
receipt kills a passing draft, absent receipt fails); CLI
create/validate/tampered/usage exit codes.

## Honest limits

Lab/synthetic validation only, no field data. A matching hash
proves the file is unchanged since the receipt was issued; it
does not prove the observation was genuine, the PoC was run
against the claimed target, or the claim follows from the
evidence — that judgement stays with the r237 gate, the r300
falsifier, and human review. Receipts bind files, not meaning.
