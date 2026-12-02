# Phase-Tail Audit v1 (Round 118)

Round 118 audited the tail of F2, F3, F7, and F8 — the ~99% each
phase carried after round 102 — by measuring full coverage
(`node --test --experimental-test-coverage`) and reading every
uncovered range in the phase's modules. Each gap is listed below
with its evidence, and marked **closed** (pinned by a test, or
fixed) or **gate** (blocked on something outside local scope) or
**defensive** (unreachable-by-construction; documented, not
pinned). Coverage is measured over the 35 modules of the four
phases: 95.07% lines / 86.85% branch / 95.35% functions before the
round, **97.36% / 90.09% / 96.92% after** (see the capability
report for the per-module table). The whole `src/` tree is 93.65%
lines.

## F2 — environment checker (`src/environment/checker.js`, 97.18% → 98.31%)

| Gap | Evidence | Status |
| --- | --- | --- |
| Tool-configuration fallback status branch had no test | `checker.js:313-316` | **Closed** — 1 test in `tests/environment-checker.test.js` (21 tests) pins the fallback status. |
| Probe-failure branch | `checker.js:230-235` | **Defensive** — unreachable by construction: the probe directory is freshly created, so it is always clean. |
| Muse attestation | phase criterion | **Gate** — needs a Muse-side attestation; outside local scope. |
| Skill-invocation verification | phase criterion | **Gate** — Meta item, parked (round 102). |

## F3 — scope / policy

`src/scope/target-store.js` 90.37% → 96.89%; `src/scope/public-target-store.js` 90.27% → 98.50%; `src/policy/approval-gate.js` 91.72% → 100.00% lines; `src/policy/operator-sessions.js` 92.35% → 94.90%; `src/policy/request-governor.js` 98.92% → 100.00% lines; `src/execution/controlled-wrapper.js` 91.47% → 93.80%.

| Gap | Evidence | Status |
| --- | --- | --- |
| Scope-store corrupt shapes, symlink writes, fresh/stale lock | `target-store.js` (uncovered before) | **Closed** — 3 tests in `tests/scope-manage.test.js` (13 tests): invalid path, corrupt shapes, symlink refusal, fresh lock fails, stale lock recovered. |
| Public-target-store entry validation, corrupt shapes, symlink, lock | `public-target-store.js` (uncovered before) | **Closed** — 3 tests in `tests/public-http-invocation.test.js` (20 tests), mirroring the scope-store pins. |
| `ApprovalGate.deny()` entirely untested | `approval-gate.js:111-119` | **Closed** — deny test: unknown request, deny-then-deny, history records `DENIED`, denied request can never be authorized. |
| `ApprovalGate.history()` untested | `approval-gate.js:149-150` | **Closed** — covered by the deny test (event sequence `REQUESTED`, `DENIED`). |
| `requireString` (approver) untested | `approval-gate.js:9-10` | **Closed** — and it found a real bug (below). |
| Operator-session store validation fail branches | `operator-sessions.js:106-186` | **Closed** — 1 test pins `storePathFor`, label/session-id validation, and five corrupt-entry fields (`token_hash`, `lease_seconds`, `status`, `heartbeat_count`, missing `session_id`); the untouched store still loads and the session still validates. |
| Request-governor constructor validation | `request-governor.js:12-13` | **Closed** — 1 test pins every invalid limit (rate 0/negative/NaN/Infinity, concurrency 0/fraction/3, budget 0/10001, non-function clock). |
| Controlled-wrapper approval-denied branch | `controlled-wrapper.js:101-103` | **Closed** — unknown approval id → `APPROVAL_NOT_FOUND`, binding mismatch → `APPROVAL_BINDING_MISMATCH`, nothing spawns, reservations released (the real approval still executes after). |
| Controlled-wrapper registration-refused-while-armed | `controlled-wrapper.js:156-158` | **Closed** — pinned with a stub switch that passes the top guard but refuses registration; a plain armed switch returns at the top guard instead, so it cannot pin this branch. |
| `catch { return false; }` in `.some()` | `target-store.js:255/279/304`, `public-target-store.js:280/305` | **Defensive** — `loadScopeTargets` validates entries and fails hard first, so the catch is unreachable on a loaded store. |
| Incident-drill failure-injection branches | `incident-drill.js` (82.45%, unchanged) | **Defensive** — worker-not-ready, registration-failed, trigger-failed, audit-incomplete branches; the happy path (drills 1–5) is tested. Injecting each failure needs a failing worker harness, not a unit pin. |
| Controlled-wrapper `collectDescendantPids` error branches | `controlled-wrapper.js:30-31, 36-39` | **Defensive** — `ENOENT`/`EACCES` while reading `/proc`; process-table races. |
| Controlled-wrapper post-registration kill re-check | `controlled-wrapper.js:166-169` | **Defensive** — a trigger landing in the gap between registration and spawn; not triggerable deterministically in a unit test. |
| Controlled-wrapper SIGKILL path in `terminate()` | `controlled-wrapper.js:137-142` | **Defensive** — needs a child that survives SIGTERM past the grace period. |
| Meta-side ceiling | phase criterion | **Gate** — parked (round 102). |

### Real bug found by the new F3 tests (fixed in this round)

`ApprovalGate.approve()` set the request status to `APPROVED` and
minted an `approvalId` **before** validating the approver with
`requireString` — so a failed approval (empty or over-long
approver) left the request permanently stuck in `APPROVED` with an
approval id that was never registered: it could never be approved
or denied again. `deny()` had the same shape (status `DENIED`
before validation). Both now validate the approver **before**
mutating the request; a failed validation leaves the request
`PENDING`. Pinned by `tests/approval-gate.test.js` ("approver must
be a non-empty string…").

## F7 — reporting

`src/report/templates.js` 92.86% → 99.14%; `src/report/generator.js` 98.32% → 98.91%; `src/analysis/validator.js` 97.90% → 98.27%; `src/analysis/ai-verdict.js` 94.96% → 99.16%; `src/analysis/cvss.js` 97.70% → 98.85%; `src/scope/target-registry.js` 98.14% → 99.79%.

| Gap | Evidence | Status |
| --- | --- | --- |
| Dead function `formatValue` | `templates.js:115-119` | **Closed** — deleted (never called). |
| `validateTemplateShape` not exported | `templates.js` | **Closed** — exported; all 14 rejection reasons pinned in `tests/report-templates.test.js` (28 tests). |
| CVSS temporal / environmental render branches | `templates.js:139, 141` | **Closed** — pinned with a synthetic finding carrying both scores. |
| `renderField` default case | `templates.js:184` | **Closed** — pinned with a synthetic template carrying an unknown field. |
| Required-field type check missing in `validateFinding` | `generator.js` | **Closed (bug fix)** — a numeric `title` passed validation because `isMissing(123)` is false and the value rendered through `String(value)`. `validateFinding` now checks that every required field except `steps_to_reproduce` is a string. Pinned by `tests/report-generator.test.js` (24 tests). |
| Non-object finding, invalid `steps_to_reproduce`, invalid `generated_at` | `generator.js:205, 266, 1055` | **Closed** — pinned in `tests/report-generator.test.js`. |
| Semantic-dedup non-object evidence entry + numeric leaf | `validator.js:477, 482` | **Closed** — pinned in `tests/semantic-dedup.test.js` (15 tests): a stray number in `evidence` never merges findings; an entry whose only content is a number is not meaningful evidence. |
| AI-verdict verifier-not-a-function, input normalization, load failures, name trim | `ai-verdict.js:116, 122, 181-199, 211-212` | **Closed** — pinned in `tests/ai-verdict.test.js` (24 tests), including the symlink-directory realpath-escape case. |
| CVSS MPR scope-changed table | `cvss.js:246-250` | **Closed** — pinned in `tests/cvss-temporal-environmental.test.js` (30 tests): the same MPR value scores differently under `MS:C` vs `MS:U`; `MPR:X` falls back to the base PR value. |
| Target-registry non-canonical hostname, bad `rate_limit`, malformed percent-encoding, unsupported method | `target-registry.js:44-45, 71-72, 111-112, 180-181` | **Closed** — pinned in `tests/scope-explain.test.js` (16 tests). |
| `suggestionFor` default case | `target-registry.js:279` | **Defensive** — unreachable through the public API: every call site passes a reason with an explicit case. |
| `templates.js` readdir catch | `templates.js:42-43` | **Defensive** — `listTemplates` readdir failure; the templates directory is committed. |
| `generator.js` data-load guards | `generator.js:145-167, 186-187, 392-393, 429` | **Defensive** — guards around committed data files and the unreachable `formatValue` caller path. |
| `validator.js` checklist data guards | `validator.js:705-733, 751-752` | **Defensive** — guards around the committed evidence-checklist data. |
| `ai-verdict.js` realpath `catch` | `ai-verdict.js:189-190` | **Defensive** — `realpathSync` throwing after `lstat` succeeded is a TOCTOU race only. |
| `cvss.js` guards | `cvss.js:78-79, 81-82, 183` | **Defensive** — data guards around the committed CVSS calc tables. |
| HackerOne / Bugcrowd templates vs live platform forms | phase criterion | **Gate** — needs a live fetch against the platform forms; fetching is outside local scope. |

## F8 — release / CI

`scripts/pre-push-check.cjs` 78.03% → 93.27% lines (100% functions); `scripts/fetch-windows-logs.cjs` 68.69% → 97.66% lines.

| Gap | Evidence | Status |
| --- | --- | --- |
| `pre-push-check` `main()` untested | `pre-push-check.cjs:182-216` | **Closed** — `main()` and `runStep` exported; `tests/pre-push-check.test.js` (11 tests) pins `--help` → 0, unknown arg → 2, `--range` without a value → 2, `--changelog-only` 1 on a code-only commit / 0 on a CHANGELOG commit, and the full gate failing (1) when a step cannot run (scratch repo without `package.json`). |
| `fetch-windows-logs` CLI surface untested | `fetch-windows-logs.cjs:149-214` | **Closed** — `main()` pins `--help` → 0, missing `--run-id` → 2, unknown arg → 2; `NETWORK_ERROR` pinned against a closed local port; `UNZIP_FAILED` / `UNZIP_MISSING` pinned via a fake `unzip` in `PATH`. `tests/fetch-windows-logs.test.js` (7 tests). |
| Green-run log archive re-fetch (`fd4ed99`, run 46052614644) | GitHub API HTTP 403 | **Gate** — still rate-limited on the shared egress IP; retried 2026-11-29, same 403. Other archives already exist in `~/workspace/sentinel-bounty/windows-ci-logs/`. |
| Official Muse skill release | phase criterion | **Gate** — parked (round 102). |

## What did not move

- **F4 (~90%)** — unchanged: the gate is the first real fetch.
- **F6 (~95%)** — unchanged: `POLICY_VERSION` untouched, no
  enforcement change (per-point F6 decisions deferred past
  round 120).
- **F5 (100%)** — unchanged: no detector added; detector total
  stays 31.
- **F0 / F1 (100%)** — unchanged: Meta items stay parked.

## How to re-audit

```sh
node --test --experimental-test-coverage <35 phase files>
# per-file table: see the capability report for round 118
npm test            # full suite
npm run pre-push    # the gate end to end
```

## Addendum — round 141 F7 re-audit

Round 141 re-audited the six F7 modules against the round-118 table:
first a full-suite re-measurement (baseline below, taken this round
before any new test), then a single-process V8 block-coverage pass
over the 33 F7 test files (all `report-*.test.js`,
`finding-validator`, `semantic-dedup`, `evidence-checklists`,
`ai-verdict`, `ai-verifier`, `cvss*`, `scope-explain`,
`scope-manage`, `scope-manager`, `scope-list-default-path`,
`pipeline-integration`, `local-http-adapter`, `operator-cli`,
`determinism`, `cli-security-self-review`, required into one
process so V8 emits one consistent range set). The block pass was
necessary because the runner's line table hides branch-only gaps:
the generator's invalid-temporal throw (`generator.js:253-255`)
never appeared in the full-suite uncovered-lines list — V8 merges
that block's range into the enclosing `if` in the full run — while
the block data showed its count at 0. Line numbers below are the
runner's; branch numbers are new in this round (round 118 recorded
lines only).

Coverage before → after (lines / branch / functions, full suite):

| Module | Before | After |
| --- | --- | --- |
| `src/report/templates.js` | 99.14 / 98.32 / 100.00 | 99.14 / 99.19 / 100.00 |
| `src/report/generator.js` | 98.91 / 96.28 / 100.00 | 99.16 / 98.71 / 100.00 |
| `src/analysis/validator.js` | 98.27 / 91.11 / 100.00 | 99.75 / 98.04 / 100.00 |
| `src/analysis/ai-verdict.js` | 99.16 / 97.22 / 100.00 | 99.16 / 98.67 / 100.00 |
| `src/analysis/cvss.js` | 98.85 / 96.43 / 100.00 | 98.85 / 97.92 / 100.00 |
| `src/scope/target-registry.js` | 99.80 / 92.19 / 100.00 | 99.80 / 97.55 / 100.00 |

Full suite after: 2418 pass, 0 fail, 5 skipped (2423 total).
This round added 27 F7 tests (the +4 in `tests/ai-verifier.test.js`
are the parallel F6 builder's, not this round's). No source file
was changed: no real bug was found.

### Closed in this round

| Gap | Evidence | Pin |
| --- | --- | --- |
| Generator throws on an invalid declared `cvss_temporal_score` (asymmetric with the environmental throw already pinned) | `generator.js:253-255` | `tests/report-f7-tail-r141.test.js` — "generator: an invalid declared cvss_temporal_score throws" |
| `groupFindingsByTarget` non-array input | `generator.js:391-393` | `tests/report-f7-tail-r141.test.js` — "groupFindingsByTarget refuses a non-array input" |
| `formatValue` empty-string fallback and `String(value)` for a non-string `cwe_id` (not a schema-required field, so both reach it) | `generator.js:428-429` | `tests/report-f7-tail-r141.test.js` — "formatValue renders an empty or non-string cwe_id instead of crashing" |
| `formatAiVerdict` every-part-unknown rendering for a malformed `ai_verdict` | `generator.js:463-466` | `tests/report-f7-tail-r141.test.js` — "formatAiVerdict renders every part of a malformed ai_verdict as unknown" |
| HTML `Not scored` for a finding with no score and no vector | `generator.js:708` | `tests/report-f7-tail-r141.test.js` — "HTML renders \"Not scored\"…" |
| HTML `Not specified` when no `generated_at` is available | `generator.js:797` | `tests/report-f7-tail-r141.test.js` — "HTML renders \"Not specified\"…" |
| Empty summary / JSONL fall back to `Unnamed Program` (JSONL pinned through the deterministic report id, which derives from the program name) | `generator.js:981, 1002` | `tests/report-f7-tail-r141.test.js` — "empty summary and JSONL reports fall back to \"Unnamed Program\"" |
| `renderSection` error names "the finding" and falls back to the section id | `templates.js:190, 193` | `tests/report-f7-tail-r141.test.js` — "renderSection names \"the finding\" and the section id…" |
| `renderTemplateReport` `Unnamed Program` / `Not specified` fallbacks | `templates.js:214` | `tests/report-f7-tail-r141.test.js` — "renderTemplateReport falls back to \"Unnamed Program\"…" |
| `loadEvidenceChecklists` shape guards: non-object spec, generic required/recommended missing or not arrays, classes missing, class without id, class with empty/bad match list, class required/recommended missing or not arrays | `validator.js:704-706, 707-709, 710-712, 724-726, 728-730, 731-733` | `tests/evidence-checklists.test.js` — "loader throws on every other malformed spec shape" (temp spec files; corrects the round-118 "defensive" label — the loader takes an explicit path, so these guards are reachable) |
| `validateFinding` non-object options returns the rule verdict only | `validator.js:320` | `tests/semantic-dedup.test.js` — "validateFinding with a non-object options value…" |
| `rootCauseKey` empty first step → `(no-steps)` | `validator.js:353` | `tests/semantic-dedup.test.js` — "rootCauseKey uses (no-steps)…" |
| `semanticallyDuplicates` non-object guard, missing type, missing asset on either side | `validator.js:515, 518-519, 421` | `tests/semantic-dedup.test.js` — "semanticallyDuplicates refuses non-objects…" |
| `semanticKeyFor` all-empty key for a null member | `validator.js:420, 535, 540` | `tests/semantic-dedup.test.js` — "semantic dedup keys a null member…" |
| AST-style evidence with array values is meaningful and merges | `validator.js:468, 475` | `tests/semantic-dedup.test.js` — "AST-style evidence with array values…" and "…with an undefined array item…" (the second also pins the `undefined` item → `'null'` arm of the `stableStringify` map and the array branch of `hasNonEmptyStringLeaf`, which the first missed because `.some()` short-circuits on the non-empty `type` string) |
| A finding without an evidence array can never be the shared side | `validator.js:495` | `tests/semantic-dedup.test.js` — "a finding without an evidence array…" |
| Merge keeps non-array steps, non-string steps/references, and the max temporal/environmental scores | `validator.js:583-587, 601, 606` | `tests/semantic-dedup.test.js` — "merge keeps non-array steps, non-string steps and references…" |
| `isThenable` accepts a function with `.then` | `ai-verdict.js:76` | `tests/ai-verdict.test.js` — "runVerifier treats a thenable function as a Promise return" |
| `runVerifier` falls back to `{}` for an `undefined` finding | `ai-verdict.js:122` | `tests/ai-verdict.test.js` — "runVerifier falls back to an empty object for an undefined finding" (the round-118 circular-finding pin exercised the `{...finding}` arm, not this one) |
| `severityForScore` returns null outside 0–10 | `cvss.js:312` | `tests/cvss.test.js` — "severityForScore returns null outside 0-10" |
| `resolveCvss` treats a non-object finding as an empty record | `cvss.js:376` | `tests/cvss.test.js` — "resolveCvss treats a non-object finding…" |
| Bracketed domain / URL host stripped before the IP check; unclosed bracket refused as not canonical; root path `/` kept; trailing-dot hostname refused; non-object target; non-boolean `requires_approval` | `target-registry.js:40, 56, 105-106, 113, 171, 199` | `tests/scope-explain.test.js` — "normalizeTarget pins the bracketed-literal, trailing-dot, and shape branches" |
| Wildcard excluded domain denies its subdomains | `target-registry.js:140` | `tests/scope-explain.test.js` — "a wildcard excluded domain denies its subdomains" |
| Overridden default path suggests editing `default_excluded_paths` | `target-registry.js:287` | `tests/scope-explain.test.js` — "an overridden default path suggests editing default_excluded_paths" |
| Text rendering covers the allowed decision, the missing target file, and `DECIDED (allow)` | `target-registry.js:391-392, 397` | `tests/scope-explain.test.js` — "text rendering covers the allowed decision…" |
| `explain` without a source cites the bare registry; fingerprint of an unregistered target is null | `target-registry.js:436, 460, 477` | `tests/scope-explain.test.js` — "explain without a source cites the bare registry…" |

### Still open after this round (all defensive or gate)

| Gap | Evidence | Status |
| --- | --- | --- |
| `listTemplates` readdir catch; `loadTemplate` `|| 'none'` (both sites) and non-ENOENT load failure | `templates.js:42-43, 96, 106, 107-109` | **Defensive** — the templates directory is committed; the branches need an unreadable directory, an empty template list, or a corrupt committed template file. |
| `loadSeverityRatings` / `loadRequiredFields` catch + validation throws | `generator.js:145-149, 163-167` | **Defensive** — fixed paths to committed data files. |
| `severityForScore` no-band throw | `generator.js:186-187` | **Defensive** — unreachable while the ratings include the 0.0 informational band (comment in code). |
| Summary / JSONL `sessionId` null fallback | `generator.js:1120, 1146` | **Defensive** — `validateFinding` requires a non-empty string `session_id`, so the first finding's session id is always one after validation. |
| `bandForScore` no-band return | `validator.js:143` | **Defensive** — the only caller passes null (early return) or a score in [0, 10], which always bands after rounding. |
| `baseMetricsKey` no-vector early return | `validator.js:435` | **Defensive** — both call sites (`semanticallyDuplicates`, `semanticKeyFor`) guard with `hasCvssVector` first; the malformed-vector `catch` at 440 is covered. |
| `stableStringify(undefined)` → `'null'` | `validator.js:466` | **Defensive** — unreachable: object values are filtered for `undefined` before recursing, and array items map `undefined` to the literal without a call. |
| `mergeFindingGroup` evidence flatMap fallback | `validator.js:579` | **Defensive** — a merged group only forms when both sides share meaningful evidence, which requires an evidence array on every member. |
| `getChecklists` catch; `resolveEvidenceClass` / `evidenceChecklistForClass` null-spec fallbacks; label fallback | `validator.js:751-752, 771, 798, 801` | **Defensive** — reachable only when the committed checklists file fails to load; every committed class carries a label. |
| `loadVerifier` realpath `catch` | `ai-verdict.js:189-190` | **Defensive** — `realpathSync` throwing after `lstat` succeeded is a TOCTOU race only (as in round 118). |
| `loadCalc` catch + validation throw | `cvss.js:78-79, 81-82` | **Defensive** — fixed path to the committed CVSS table. |
| `roundUp` final return | `cvss.js:183` | **Defensive** — mathematically unreachable: `rest = intInput − floor(intInput/10000)·10000 ≥ 0` always, and `rest = 0` is handled by the `%` check above. |
| `normalizeRequestPath` non-`/` prefix | `target-registry.js:131` | **Defensive** — the input is a URL pathname, which always starts with `/`, and decoding + normalizing preserves the leading slash. |
| `trailEntry` description fallback | `target-registry.js:250` | **Defensive** — every caller passes a rule from `TRAIL_RULES`, which all carry descriptions. |
| `suggestionFor` default case | `target-registry.js:296` | **Defensive** — unreachable through the public API: every call site passes a reason with an explicit case (as in round 118). |
| HackerOne / Bugcrowd templates vs live platform forms | phase criterion | **Gate** — needs a live fetch against the platform forms; fetching is outside local scope (as in round 118). |

### Observations (not bugs, not fixed)

- `renderTemplateReport` with an unvalidated finding that has a
  `title` but no `severity` throws a bare `TypeError` from
  `renderField` (`severity.toUpperCase()`). The module's contract
  is validated findings — the generator validates before rendering —
  so this is a caller-contract violation, not a defect in the
  validated flow. Left as-is.
- The working tree also contains the parallel F6 builder's changes
  (`src/verification/ai-verifier.js`,
  `tests/ai-verifier.test.js`, `docs/ai-verifier-v1.md`,
  `docs/policies-f6-v1.md`); this round did not touch them, and no
  commit or push was made (coordinator's job).
