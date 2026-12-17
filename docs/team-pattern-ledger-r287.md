# Team-pattern ledger (round 287, 17 Dec 2026)

Round 6 of the r282–r290 experienced-hunter adaptation sequence
approved 17 Dec 2026. Local lab only: no target contacted, no
login/submit/scanner/X. Seed entries are retrospective, from
round docs only; this is not a new audit of any program.

## Why

An experienced hunter carries a memory of the team behind the
program: where its audits were shallow, which bug classes
already escaped once, which areas are sloppy, and where the
live configuration contradicts the documented claim. Ours lived
in round docs and prose memory, so each new round had to
rediscover it — Maxy governance, the Maxy SDK, the Exponent
duplicate that saved a draft, the Chainlink F1–F4 classes —
or, worse, didn't. This ledger makes that memory a record the
next round reads before recon, per program and per bug class.

## What shipped

- `src/analysis/team-pattern-ledger.js` — offline helper
  (`parseLedger`, `addEntry`, `queryLedger`,
  `renderLedgerMarkdown`, `LEDGER_TEMPLATE`). Zero I/O, zero
  network.
- `knowledge/team-pattern-ledger.json` — the seeded ledger
  (7 entries, below). This is the file future rounds read and
  append to.
- `scripts/team-pattern-ledger.cjs` — CLI: `--template`,
  query (`--program`, `--class`, `--kind`, `--area`, `--tag`,
  `--limit`, `--format json|markdown`), `--validate`, and
  `--add <entry.json> [--write] [--supersede]` (dry-run by
  default). Exit 0 ok including duplicate no-op, 1 conflict
  declared and not written, 2 usage/IO/validation.
- Integration with the r259 recon template: `RECON_TEMPLATE`
  now tells the operator to read the ledger briefing before
  recon and write new patterns back after the round.
- `tests/team-pattern-ledger.test.js` — 15 discriminative
  tests (read, write, dedupe, merge, conflict, supersede, CLI).

## Format

`{schema_version: 1, entries: [...]}`. Each entry pins:

- `program`, `pattern_kind`, `bug_class`, `area` — together
  the entry's identity;
- `pattern_kind`, one of `shallow-audit` (audit dangkal),
  `escaped-bug-class` (kelas bug yang pernah lolos),
  `sloppy-area` (area ceroboh), `config-vs-claim`
  (konfigurasi vs klaim);
- `observation` — what happened, factually;
- `check` — what the next round must examine. Required: a
  pattern without a check is trivia;
- `evidence` — round-doc/report pin. Required: a pattern
  without evidence is rumor;
- `confidence` (`confirmed|observed|inferred`), `impact`
  (`critical|high|medium|low|info`), `occurrences`, optional
  `tags`, `first_seen`/`last_seen`.

## Query: relevant patterns, weighted

Query is per program and/or bug class (`--kind`/`--area`/`--tag`
narrow further). Relevance is program match **or** class match:
a class that escaped on another program is still a lesson for
this one, ranked below the program's own history. Every result
carries a priority weight with its breakdown — kind
(config-vs-claim/escaped-bug-class 40, shallow-audit 30,
sloppy-area 25) + impact (critical 30 … info 3) + confidence
(confirmed 15, observed 10, inferred 4) + occurrences
(capped at 5, ×3) + relevance (program 25, class 20, kind/area
10, tag 5) — so the next round reads the check lines in a
defensible order and can argue with the ranking. An empty
result says so explicitly: no pattern recorded is not evidence
the team is clean.

Seed answers, pinned by tests: `--program maxy` returns
governance config-vs-claim (108) then SDK sloppy-area (102);
`--class missing-code-check` returns exactly Chainlink F2
direct-funding (92) and F1 consumer-registration (85), while
`oracle-zero-answer` (F3) and `oracle-staleness-underflow`
(F4) stay distinct classes; `--program maxy --class
missing-code-check` returns Maxy's own two first, then the
transferred Chainlink lesson.

## Write: dedupe, merge, conflict declared

Identity is program + pattern_kind + bug_class + area.
`addEntry` never mutates its input and returns one of:

- `added` — no identity match, appended;
- `duplicate` — identity match, substantive fields equal
  (case/whitespace/trailing punctuation ignored): ledger
  unchanged, occurrences **not** inflated. The same entry
  written twice is never double;
- `merged` — same observation/check, new evidence pin: pins
  combined into the one entry, occurrences/last_seen advanced;
- `conflict` — identity match but observation, check,
  confidence or impact materially differs: **not written**,
  conflict declared field by field (existing vs incoming) so
  a human resolves it. CLI exits 1 and leaves the file
  untouched;
- `superseded` — only with the explicit `--supersede` flag:
  the new entry replaces the old, `first_seen` preserved, the
  conflict still reported.

A ledger file that already contains a duplicate identity fails
validation — dedupe is a property of the record, not just of
the write path. CLI `--add` is a dry run unless `--write`;
writes go through a temp file plus rename.

## Seed (real cases only)

- **Maxy, config-vs-claim / governance-config / governance**
  (confirmed, high, ×2): documented 48-hour timelock and
  multisig/no-single-key vs live delay 0 on BNB Chain and
  Avalanche and Safe 1-of-1 on all five chains (r223/r229;
  pinned in `docs/governance-enumeration-r254.md` and
  `docs/claim-vs-live-r255.md`). Check: read `getMinDelay` and
  Safe threshold/owners per chain against the dated claim.
- **Maxy, sloppy-area / sdk-surface / sdk** (confirmed, high,
  ×5): the SDK produced 5 of the 12 submitted reports (r230).
  Check: audit the SDK as a first-class surface (r286), not
  integration glue.
- **Exponent, shallow-audit / duplicate-audit / prior-audit**
  (confirmed, medium): r234 draft listed audit PDFs unread;
  r235 read them and Certora L-02 covered the exact
  `ensure_trackers` lines with the opposite conclusion —
  draft do-not-submit. Check: duplicate search over prior
  audit PDFs before drafting (r256/r237).
- **Chainlink, escaped-bug-class ×4** (r192, corpus labels
  r204): F1 missing-code-check / consumer-registration (low),
  F2 missing-code-check / direct-funding (medium) — same class,
  sibling entry points; F3 oracle-zero-answer / feed-pricing
  (low); F4 oracle-staleness-underflow / feed-timestamp
  (info). Checks pin the sibling sweep and the feed
  edge-input set (zero answer, future timestamp, stale round).

## Limits

The ledger judges the record, not the team: a stale pattern
can mislead, which is why evidence pins are mandatory and
conflicts surface instead of overwriting. Weights are a stated
heuristic, not a probability. The seed covers three programs;
a program with no entry is unrecorded, not clean — the query
note says so. Nothing here contacts a target or authorises a
submit; r237/r255/r256 gates still apply at draft time.
