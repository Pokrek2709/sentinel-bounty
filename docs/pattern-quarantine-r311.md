# Quarantine pola detektor (round 311, 17 Dec 2026)

Round 4 of the r308–r313 ARTEX / Decepticon / ARTEX-Ultra
idea-adoption sequence approved by the user 17 Dec 2026
("Adopsi ke skill sentinel bounty"). Local lab only: no target
contacted, no login/submit/scanner/X, no transaction.

## What was adopted, what was rejected

Adopted as an idea only, reimplemented from scratch (no AGPL
code copied): new detector patterns enter an immutable
versioned quarantine and become active only after approval by
someone other than the submitter; rollback appends a new
version instead of rewriting history. Rejected and NOT
implemented: installing ARTEX/Decepticon/ARTEX-Ultra/Phantom32;
copying AGPL code; offensive C2 / lateral-movement /
privilege-escalation chains; Kali scanners; MITM
browser-session capture; wireless/hardware attacks; paid LLM
APIs.

## Why

The r287 team-pattern ledger dedupes entries and surfaces
conflicts, but a written entry is immediately queryable — a
wrong lesson learned from one audit silently steers the next
round and becomes permanent. Quarantine adds the missing
state machine between "someone wrote a pattern" and "the
pattern is active".

## The state machine

`src/analysis/pattern-quarantine.js` + CLI
`scripts/pattern-quarantine.cjs` (operations applied in order;
exit 0 applied, 1 refused, 2 usage/IO). The store is an
append-only, hash-chained event log
(`{schema_version: 1, events: [...]}`); every operation returns
a new store, inputs are never mutated, and
`verifyQuarantineChain` recomputes sequence, prev-hash linkage
and per-event hashes — edited history is refused on load.

- `submitPattern` — new pattern content enters as a
  quarantined immutable version (visible in
  `quarantineStatus`, never in `activePatterns`); identical
  resubmission is a no-op duplicate; changed content is the
  next version, the old version stays in the log untouched;
- `approvePattern` / `rejectPattern` — decision on the latest
  quarantined version only, by someone other than the
  submitter (self-approval throws); re-deciding an approved
  or rejected version throws — submit a new version instead;
- while a new version is quarantined, the previously approved
  version stays active;
- `rollbackPattern` — appends a rollback event restoring the
  previous approved version, or deactivating when there is
  none; reason required; rolling back with nothing active
  throws;
- `activePatterns` returns only approved, currently-active
  versions — quarantined, rejected and rolled-back patterns
  can never appear.

Feed: r287 ledger entries are the natural `entry` payload;
the quarantine wraps them without changing their shape.

## Validation and limits

8 new tests: quarantined-not-active, non-submitter approval,
self-approval refused, rejection on record, duplicate no-op
vs new version, rollback restore/deactivate, tampered history
refused, unknown pattern fail-closed, CLI exit codes. Limits:
approval is a recorded name, not an authenticated identity —
in this local lab the separation-of-duties check is only as
strong as the operator's honesty about who submitted and who
approved. Wiring `activePatterns` into the r287 query path is
future work; this round ships the state machine and its
guarantees, lab-validated only.
