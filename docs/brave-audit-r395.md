# Brave small-repo audit, tenth set — r395 (2026-12-23)

Operator batch r394–r396. Same HackerOne scope as r385–r394
(non-fork, non-deprecated/archived repos under github.com/brave
and brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email, or
submit. The twenty-seven r385–r394 repos were not repeated.

## Repos chosen

- `brave/svg-resizer` @ `949d367` (2026-05-04) — SVG resize
  CLI via rsvg-convert (JavaScript, 1 file / 127 lines swept).
- `brave/calendar-duration-rs` @ `780519b` (2026-02-07) —
  calendar duration library (Rust, 3 files / 429 lines).
- `brave/webkit-content-filter-validator` @ `9ed91e2`
  (2026-09-03) — WebKit content-filter validator as a Lambda
  (Python, 1 file / 48 lines swept; `src/main.c`, 142 lines,
  reviewed manually — outside the sweep extension set).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r394; vendor, node_modules, testdata excluded):
**135 invocations, 8 findings, all false positives** on
triage — svg-resizer 3 (dangerous-call on `execFileSync`,
path-traversal on operator CLI arguments); calendar-duration-rs
4 (guarded unwrap/expect, index arithmetic);
webkit-content-filter-validator 1 (dangerous-call on the fixed
subprocess command).

Manual review of the valuable paths, tested-negative:

- The Lambda runs a fixed command with no shell, body on
  stdin, zstd decompression capped at 64 MB, 60 s timeout
  (`lambda/app.py:5,16-20`).
- svg-resizer uses `execFileSync` with an argument array, no
  shell (`svg-resizer.js:98-101`).
- Duration parsing uses `unwrap_or(0)` (`src/lib.rs:42-48`).

Below-gate observations (2): (1) the C validator builds a
predictable temporary store path, `srand(getpid())` +
`./ContentFilterStore.tmp<rand>` in the Lambda `/tmp` cwd, and
removes it recursively via `nftw` (`src/main.c:42-46,77`) —
pre-planting or collision needs local write access in the same
environment, not provably attacker-reachable from source, so
it fails the r237 reachable-sequence gate today. (2) svg-resizer
CLI arguments (`--format`/`--input`) can shape the output path
and rsvg-convert options (`svg-resizer.js:77,83-96`) — the
operator's own input to a local CLI, not an attacker path.
Public duplicate check: disclosed advisories are
WebKitGTK/browser CVEs, none matching these repos' current
source; private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (svg-resizer CLI source;
calendar-duration-rs parse/ops source; validator Lambda + C
source; detector sweep across all three repos; public
duplicate check), 3 unreachable (live Lambda deployment — no
live hunting this round; brave-core/browser surface — out of
this round's small-repo scope; private duplicate status).
0 candidates above the gate, 2 below-gate observations.
Honestly empty for the three repos audited at source level
(30 Brave small repos audited across r385–r395); the Brave
program as a whole is not honestly empty, so no checkmark.
No draft, email, or submit.
