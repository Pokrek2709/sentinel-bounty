# Hypothesis notebook + target memory — round 354 (20 Dec 2026)

Fourth round of the r351–r359 hunter-methodology adoption the user
authorized 20 Dec 2026 (zseano/Jhaddix/NahamSec principles,
reimplemented — no third-party text, code, or toolchain copied).
Local lab only: no target contacted, no scanner, no account, no
submit. Builds on r351 (how a target may be worked), r352 (what
the program consists of), and r353 (how a feature flows per
sibling): r354 is where the unproven candidates those rounds
produce are *kept*, so a later round starts from what was already
tried instead of re-deriving — or worse, re-hunting — it.

## What was built

- `src/analysis/hypothesis-notebook.js` — pure
  `buildHypothesisNotebook(input)` and
  `mergeHypothesisNotebook(previous, next)`, zero I/O, zero
  network. Persistence is the JSON file the operator keeps; this
  module validates, normalizes, merges append-only, and decides
  what a real change reopens.
- `scripts/hypothesis-notebook.cjs` — offline CLI
  (`--input notebook.json [--case <name>] [--previous prev.json]`,
  freeze-gated like the other scripts). Exit 0 built with an
  unproven entry or reaudit trigger, 1 built but everything
  settled and nothing triggered, 2 usage/IO/validation error.
- `tests/hypothesis-notebook.test.js` (15 tests) +
  `tests/fixtures/hypothesis-notebook-r354.json` (4 synthetic
  cases: mixed notebook with target memory and changes, settled
  notebook, gate-passed confirmed record, bare open entry).

## Entry format: a hypothesis is not a finding

Every entry carries the same six fields: `observation` (what was
seen), `hypothesis` (what it might mean), `tried` (attempts with
outcomes `inconclusive`/`supports`/`refutes`/`blocked`),
`falsifier` (the observation that would kill it), `reopenWhen`
(the real change that would justify looking again — a change
kind, `kind:<change-id>`, or `surface:<surface>`), and `status`
(`open`, `parked`, `falsified`, `duplicate`,
`source-proven-runtime-unconfirmed`, `confirmed`). Every entry
comes back `finding: false`, `severity: null`, and `findings` is
always empty — even a `confirmed` entry, which is only a record
that the pre-draft gate (r237) + evidence receipt (r299) + blind
falsifier replay (r300) already passed elsewhere. The notebook
confirms and submits nothing.

## Target memory

Alongside the entries, the notebook keeps what is known about the
target: `memory.patches` (what the team already fixed, on which
surfaces, when), `memory.features` (touched vs untouched),
`memory.untouchedSurfaces` (surface never exercised — a gap, not
a clean bill), and `memory.teamPatterns` (how this team behaves,
e.g. guard fixes landing on all siblings at once, with what to
watch for). A surface listed untouched while a touched feature
sits on it warns as possibly stale memory; an open entry with
nothing tried warns too.

## Reaudit is triggered by real change, not re-sweeping

Declared `changes` are classified: `patch`, `feature`, `scope`,
`deployment`, and `dependency` are real changes; `docs-only`,
`no-change`, and `resweep` are not. A real change triggers reaudit
only of the entries/surfaces it touches: parked/falsified/
duplicate entries whose `reopenWhen` matches come back as
`reopenCandidates` (with the next check against their falsifier),
and untouched surfaces the change hits are named. A re-sweep of an
unchanged surface is recorded and explicitly triggers nothing —
it is how rounds burn themselves re-proving the same negative.
Reopen candidates do not change status by themselves; status
moves only on new tried evidence.

## Fail-closed rules

- Duplicate entry/memory/change id, unknown status/enum/field
  (including a caller-supplied `finding`/`severity`/
  `touchAllowed` — nobody self-promotes), empty
  observation/hypothesis/falsifier: throw.
- `confirmed` without all three gate records passed
  (`preDraftGate: passed`, an `evidenceReceipt` token,
  `falsifierReplay: passed`) or without a supporting attempt:
  throw. A confirmed claim is a gate outcome, not an opinion.
- Status must match the newest tried evidence: `falsified`
  requires a refuting attempt as the latest; an `open`/`parked`
  entry whose latest attempt refutes it throws (a reopened entry
  keeps its refuting attempt in history, followed by newer
  attempts); `source-proven-runtime-unconfirmed` requires a
  supporting attempt.
- `duplicate` requires `duplicateOf` naming another existing
  entry; `duplicateOf` anywhere else throws.
  `parked`/`falsified`/`duplicate` without `reopenWhen` throws —
  a closed candidate with no stated reopen condition is how real
  changes get missed.
- Merge is append-only: entries and memory may be added, never
  silently dropped; observation/hypothesis/falsifier are
  immutable; tried history must be preserved as a prefix; status
  transitions follow an allowed map (`duplicate` and `confirmed`
  are terminal); a `falsified` entry reopens to `open` only when
  a matching real change is declared in the new revision.
- Honest denominator = entries + the always-unreachable
  `private-duplicates` group (same honesty rule as r351–r353);
  unproven = open + parked + source-proven-runtime-unconfirmed.

## Fixture results

Mixed notebook (5 entries: 1 open, 1 parked, 1 falsified,
1 duplicate, 1 source-proven; memory with 1 patch, 2 untouched
surfaces, 1 team pattern): an authz-rework patch reopens the
falsified IDOR candidate, a new mobile-editor feature reopens the
parked mobile-render candidate and hits untouched mobile, a
weekly re-sweep triggers nothing — 2 reaudit triggers,
2 reopen candidates, denominator 6, 0 findings. Settled notebook:
0 unproven, docs-only change triggers nothing, CLI exit 1.
Confirmed record: gate-passed entry recorded, still
`finding: false`. Bare open entry: stale/untried warning fires.

Recall 44/44, FP 12 unchanged (no detector touched). Suite and
crossref measured at commit time; see CHANGELOG r354.
