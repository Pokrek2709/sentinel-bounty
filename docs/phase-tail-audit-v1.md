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
