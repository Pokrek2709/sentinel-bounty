# Sentinel Bounty

Sentinel Bounty is an early-stage, safety-first foundation for an AI-assisted security research workflow. Its skill contract defines two role-based operating modes—a Lead Bug Hunter and an independent Security Architect / Reviewer—to improve hypothesis quality and challenge findings without claiming human credentials or expanding authorization. It has been tested as a **custom local Muse skill** that invokes its CLI through the shell, but it is **not an official or verified Meta Muse manifest integration**. See [initial Muse capability evidence](docs/muse-capability-evidence-2026-11-18.md) and its [follow-up](docs/muse-capability-followup-2026-11-19.md).

The repository is safe to clone and inspect as a private prototype. The documented CLI commands perform local validation only: they do not resolve hosts, make network requests, or run security scanners. The separate HTTP adapter is restricted to an explicitly local `localhost` lab and is not exposed as a public-target command.

## Status

Implemented locally:

- Environment capability checker with explicit `verified`, `unavailable`, `not_tested`, and `not_verified` states.
- Default-deny target registration and HTTP(S) DNS-host scope matching.
- Allowlists, excluded domains, and safe-path exclusions.
- Per-domain token-bucket rate governor, request budgets, concurrency limits, and local server-pressure backoff state.
- Bound single-use approval gate, fixed-command wrapper, persistent kill-switch state, and token-gated operator CLI for local lab execution.
- GET-only `localhost` HTTP adapter with bounded audit logging for the local lab.
- Lab-local finding pipeline over fixtures only: a fixture-based detector stub that emits normalized findings ([detection-stub-v1](docs/detection-stub-v1.md)) behind a pluggable detector interface with a `sentinel detect` command ([detector-interface-v1](docs/detector-interface-v1.md)), a rule-based finding validator with deduplication and an evidence checklist ([validation-v1](docs/validation-v1.md)) plus a pluggable AI-verdict interface that is advisory-only ([ai-verdict-v1](docs/ai-verdict-v1.md)), CVSS 3.1 base-vector parsing and scoring ([cvss-vector-v1](docs/cvss-vector-v1.md)) plus temporal and environmental metrics ([cvss-temporal-environmental-v1](docs/cvss-temporal-environmental-v1.md)), and a deterministic report generator (`sentinel report`, [reporting-v1](docs/reporting-v1.md)) that groups findings by asset ([report-grouping-v1](docs/report-grouping-v1.md)) and, only with an explicit opt-in, by target ([report-mixed-targets-v1](docs/report-mixed-targets-v1.md)) with platform templates for Immunefi, Code4rena, HackerOne, and Bugcrowd ([report-templates-v1](docs/report-templates-v1.md); HackerOne and Bugcrowd layouts not platform-verified) and a standalone HTML export ([report-html-v1](docs/report-html-v1.md)) and a flat CSV export ([report-csv-v1](docs/report-csv-v1.md)) and a compact plain-text summary export ([report-summary-v1](docs/report-summary-v1.md)) and a streaming JSONL export ([report-jsonl-v1](docs/report-jsonl-v1.md)) and a report diff between two runs (`sentinel report-diff`, [report-diff-v1](docs/report-diff-v1.md)) and a report validation command (`sentinel report validate`, [report-validate-v1](docs/report-validate-v1.md)) and a report merge command (`sentinel report merge`, [report-merge-v1](docs/report-merge-v1.md)) and a report anonymize command for sharing (`sentinel report anonymize`, [report-anonymize-v1](docs/report-anonymize-v1.md)) and a report split command (`sentinel report split`, [report-split-v1](docs/report-split-v1.md)) and a report filter command (`sentinel report filter`, [report-filter-v1](docs/report-filter-v1.md)) and exported shared report-summary helpers ([report-helpers-export-v1](docs/report-helpers-export-v1.md)) and a shared `generated_at` helper for derived reports ([report-generated-at-helper-v1](docs/report-generated-at-helper-v1.md)) and a report stats command for a compact triage summary (`sentinel report stats`, [report-stats-v1](docs/report-stats-v1.md)) and a report render command that re-renders an existing JSON report into another format (`sentinel report render`, [report-render-v1](docs/report-render-v1.md)). No scanner is invoked and nothing here performs detection against any target.

Not implemented yet:

- Meta Muse manifest, installation, activation, or tool-permission integration.
- DNS resolution guard, real scanner integration (only a fixture-based detector stub exists), crawling, or any public-target network adapter.
- Persistent approval/session state and a Muse-native operator API.

An in-scope decision does not authorize execution. No real target may be tested unless authorization, scope enforcement, approval, kill switch, audit, and a reviewed network adapter are all in place.

## Hunter methodology (rounds 351–359) and measured capability

Rounds 351–359 adopted a hunter methodology (principles
reimplemented locally; no third-party text, code, or toolchain
copied). Every stage is a pure offline function plus a
freeze-gated CLI under `scripts/` that reads only local JSON
files — no network, no scanner, no target contact. Hypotheses
stay hypotheses (`finding: false`, `severity: null`, `findings`
always empty) until the evidence gate says otherwise, and
private-duplicate status is always counted unreachable, never
silently settled.

| Round | Stage | What it decides |
| --- | --- | --- |
| r351 | [target-condition router](docs/target-condition-router-r351.md) | How a target may be worked: `source-audit`, `manual-two-account`, `manual-single-account`, `recon-only`, or `no-go`, from scope/safe-harbor, source, account, capital/fee, AI and automation rules read from the official program page. Anti-AI, required capital/paid account/non-refundable fee, unverified scope, unstated AI/automation rules, and missing safe harbor/account/operator word all fail closed. |
| r352 | [passive asset graph](docs/asset-graph-r352.md) | What the program consists of: program/domain/repo/package/api/mobile/extension/contract/docs/deployment nodes from passive/official sources only; active sources rejected, out-of-scope context-only, unknown scope unreachable. |
| r353 | [feature-flow graph + sibling matrix](docs/feature-flow-graph-r353.md) | How one feature flows (actor → input → state → output → authorization → side-effect) on each web/mobile/api/extension/sdk/contract sibling; guard/state-scope/reflection differences become hypotheses with a next check, never findings. |
| r354 | [hypothesis notebook](docs/hypothesis-notebook-r354.md) | Where unproven candidates and target memory persist append-only; a real change (patch/feature/scope/deployment/dependency) touching an entry's reopen condition triggers reaudit — a re-sweep alone never does. |
| r355 | [historical surface mining](docs/historical-surface-mining-r355.md) | What pinned local history (changelog/advisory/docs/package artifacts, pin + sha256 verified) says may still be alive: guard removals, legacy endpoints, unpatched siblings. |
| r356 | [bundle/JS/API artifact miner](docs/bundle-artifact-miner-r356.md) | What pinned passive artifacts (JS bundle/HTML/JSON config/OpenAPI/GraphQL/source map) name: routes, parameters, roles, feature flags, operations, API bases. Secret-like values are hash-only, never printed. r361: `--dir <tree> --pin-ref <commit>` inventories a local clone itself (bounds fail-closed, TS/TSX source patterns). |
| r357 | [heat-map + one-path selection](docs/heat-map-selection-r357.md) | Which one path gets the next hour: smell score (computed, never caller-supplied) + program health + per-surface heat map → one selected path with hypothesis/falsifier, or an explicit no-go/needs-evidence/program-skip verdict. Unknown signals lower confidence and cap eligibility; they are never read as zero, free, or allowed. r361: shared program-facts record from the r351 router (`--router-input`), so verified capital/fee/AI facts are not re-asked. |
| r358 | [evidence pack](docs/evidence-pack-r358.md) | What the selected path must produce before it may be called a finding: redacted request/response (pin recomputed), screenshot/video metadata+hash, dummy account/workspace map, reproduction steps, falsifier with control, timestamps, hash chain. `confirmed` without the pre-draft + receipt + blind-falsifier gate is refused. |
| r359 | [capability curriculum](docs/capability-curriculum-r359.md) | What Sentinel can actually do per surface class, measured from fixtures, and how disclosed patterns become curriculum (hypothesis + falsifier, never payload). |

### Measured metrics (round 433)

- Round 433 swept the r431/r432 Go shapes on a second
  codebase, Gitea (2,201 own-code non-test Go files):
  1 added hit vs pre-r431 detectors, an xorm builder.Eq/Like
  SQL-helper FP (parameterized predicates, the squirrel
  class from r432 in xorm names); loopvar 0 added, quota
  TOCTOU 0 hits again (3,804 files across both sweeps, no
  field evidence either way); narrow fix brought added
  hits 1→0 with 0 added FP (docs/go-precision-r433.md).
  Metrics below are re-measured at r436 (r434 Tyk and
  r435 Gokapi sweeps: TOCTOU 0 hits in four sweeps, 4,543
  files, sweep line recommended closed; r436 npm
  field-recall repair, docs/npm-field-recall-r436.md).
- Detector recall **163/163** on the labeled corpus
  (`node scripts/measure-recall.cjs`): Solidity 32, Go 38
  (r364 unsafe-pattern + r365 race + r373 cross-function
  SSRF + r431 field-repair synthetic fixtures, fixture-proven
  only), api 24
  (r367 synthetic fixtures), npm 27 (r368 synthetic
  fixtures + r436 field-repair fixtures), mobile 30 (r366 fixtures + r375 five-subshape
  fixtures), Rust 6,
  tainted-dataflow 4, TypeScript async-race 2; 7 further labels
  have no detector and are counted apart, never as misses.
- npm field recall **18/20** on real advisory excerpts (r369
  dataset, repaired r436, corpus/npm-field: 2 cases per
  pattern for 10/12 patterns, baseline 5/20 before r369
  in-pattern fixes, 15/20 after r369, 18/20 after r436
  narrow shapes — empty-able separator-group and lazy
  any-char + backreference ReDoS, protocol-relative
  first-segment template SSRF — patched-excerpt FP 0/14,
  fixtures 24/24 + 0/24 and r436 3/3 + 0/7; decompress and
  event-stream remain structural excerpt limits; files-field
  leak and exports bypass had no quotable published case,
  field recall still unmeasured there).
- Go field recall **14/18** on real advisory excerpts (r370
  dataset, repaired r431, corpus/go-field: 2 cases per pattern
  for 7 patterns, 1 each race-counter/loopvar, baseline 6/18
  before r370 in-pattern fixes, 11/18 after r370, 14/18 after
  r431 narrow shapes — one-hop helper-parameter SQL, quota
  TOCTOU counter, range-variable address capture —
  patched-excerpt FP 0/12, fixtures 14/14 + 0/14, 12/12 + 0/12
  and r431 6/6 + 0/8; race slot/chanclose/waitgroup had no
  quotable published case, field recall still unmeasured
  there; SSRF 0/2, vendor path, and API-contract map remain
  structural excerpt limits, broadenings rejected).
- Mobile field recall **20/21** on real advisory excerpts
  (r371, corpus/mobile-field: 2 cases per pattern for all 10
  patterns plus a third weak-crypto bare-"AES" case, baseline
  14/21 with patched-excerpt FP 2/18 before in-pattern fixes,
  patched FP 0/18 and fixture 20/20 + 0/20 unchanged after;
  NewsBreak data:-URL deep link is the remaining guard-quality
  miss; the five subshapes named field-unmeasured there —
  implicit exported, onReceivedSslError proceed, strings.xml/
  meta-data secrets, LAContext biometric,
  NSAllowsArbitraryLoadsInWebContent — are fixture-proven
  since r375, 10/10 + 0/10, field recall still unmeasured).
- Api field recall **20/23** on real advisory excerpts
  (r372, corpus/api-field: 2 cases per pattern for 11/12
  patterns, pagination 1 case, baseline 8/23 with
  patched-excerpt FP 1/23 before in-pattern fixes, patched
  FP 0/23 and fixture 24/24 + 0/24 unchanged after; Langflow
  POST validate/code, OpenCode bare cors() without
  credentials, and mcp-searxng stack-via-MCP-logging are the
  remaining out-of-shape misses).
- False positives **12** on the clean-code FP set (re-measured
  r436: 118 files, 68 detectors, 8,024 invocations, 12 findings;
  the Go/mobile/api/npm detectors skip Solidity files via their
  language gates).
- Test suite **4,159** (4,154 pass / 0 fail / 5 skipped),
  docs cross-reference guard **8/8**.
- Per-class capability is scored only from positive + negative
  fixtures with measured recall/FP. **Go is measured
  fixture-proven since r364, race included since r365**
  (26+26 labeled fixtures, field precision measured on
  Mattermost, field recall still open); **mobile is measured
  fixture-proven since r366** (20+20 labeled fixtures plus
  r375 five-subshape 10+10, Keeper iOS sweep leads below
  gate, field recall 20/21 r371,
  device/runtime confirmation still open); **api is measured fixture-proven
  since r367** (24+24 labeled Express/FastAPI/Flask fixtures,
  Keeper client sweep 0 leads, field recall 20/23 r372,
  cross-file guards and live two-account confirmation still
  open); **npm is measured
  fixture-proven since r368** (24+24 labeled source+manifest
  fixtures, Keeper sweep 27 leads all FP/below gate, tarball/
  registry/cross-file confirmation still open). No unmeasured
  class remains; every class scores from fixtures, with field
  recall, runtime/device confirmation, cross-file guards,
  private duplicates, and unpublished source still named open.
  A capability claim above hypothesis-only without fixtures
  fails closed.

### Offline CLI use

Each stage takes a local JSON file (or a fixture file plus
`--case <name>`); exit 0 means the stage produced its positive
verdict, 1 means it built but the verdict is a gap/no-go, 2 is a
usage/IO/validation error:

```sh
node scripts/target-condition-router.cjs --input target.json
node scripts/asset-graph.cjs --input graph.json
node scripts/feature-flow-graph.cjs --input flow.json
node scripts/hypothesis-notebook.cjs --input notebook.json
node scripts/historical-surface-mining.cjs --input mining.json
node scripts/bundle-artifact-miner.cjs --input mining.json
node scripts/bundle-artifact-miner.cjs --dir <local-tree> --pin-ref <commit> [--scope in] [--exclude-tests]
node scripts/heat-map-selection.cjs --input heatmap.json [--router-input router.json]
node scripts/evidence-pack.cjs --input pack.json
node scripts/capability-curriculum.cjs --input curriculum.json
node scripts/measure-recall.cjs
npm test
```

### Boundaries

- **Local lab only.** Detectors and the r351–r359 stages run
  over local files/fixtures. There is no network scanner, no
  crawling, no enumeration, and no public-target adapter; the
  only HTTP adapter is GET-only `localhost` for the local lab.
- **Authorization first.** An in-scope decision does not
  authorize execution. Live work needs the program's written
  rules verified, safe harbor, the operator's explicit word for
  that target, and the approval/kill-switch/audit controls —
  the r351 router encodes exactly those fail-closed checks.
- **No capital.** Programs that require funds, a paid account,
  or a non-refundable submit fee for the valuable surface route
  to `no-go`; unknown capital is needs-evidence, never free.
- **Anti-AI rules are hard stops.** A program that prohibits
  AI/automated assistance routes to `no-go`; an unstated AI rule
  is needs-evidence, never permission. Reports are never
  dressed up as human work.
- **No payloads, no secrets.** Disclosed patterns enter the
  r359 ledger as hypothesis + falsifier only; evidence packs
  carry redacted pairs and media hashes, and secret/PII-shaped
  material is refused without ever being printed.

## Requirements

- Node.js 18 or later.
- No npm dependencies are currently required.
- Python is not required: no component of this skill invokes a Python
  interpreter (round 46 removed the `check-env` Python probe, which
  reported a capability nothing used).

`sentinel check-env` enforces the Node.js 18 floor and reports, for each
unavailable documented tool, why it matters and how to install it; see
[docs/check-env-audit-v1.md](docs/check-env-audit-v1.md). Note that
`check-env` is a capability report, not a gate — it exits 0 even when
tools are unavailable; `sentinel verify-install` is the gate.

## Install (for other people)

Install this prototype as a local custom skill. It is not an official or verified Meta Muse integration, and installing it does not authorize testing any real target.

1. Clone the repository:

   ```sh
   git clone https://github.com/Pokrek2709/sentinel-bounty.git
   cd sentinel-bounty
   ```

2. Check the requirements: Node.js 18 or later; no npm dependencies are currently required.
3. Install it as a custom skill by following [docs/adapt-to-agent.md](docs/adapt-to-agent.md). That document is the step-by-step adaptation procedure: read `skills/sentinel-bounty/SKILL.md`, copy the skill (the contract plus `bin/`, `src/`, `schemas/`, `policies/`, `examples/`, `knowledge/`, `agents/`) to your agent platform's skill location, and record what was changed. For Muse, `SKILL.md` goes at the installed skill directory's root (for example `~/workspace/custom-skills/sentinel-bounty/SKILL.md`). Do not describe the result as an official or verified integration.
4. Verify the install from the repository (or installed) root. These commands are local-only and make no network request:

   ```sh
   npm test
   node bin/sentinel.js verify-install
   node bin/sentinel.js check-env
   node bin/sentinel.js kill-switch status
   node bin/sentinel.js check-scope --target examples/local-target.example.json --url https://app.example.test/docs
   ```

   Expected: `npm test` passes; `verify-install` exits 0 with all eleven checks PASS (Node >= 18, CLI reachable, CLI syntax valid, kill-switch inactive, audit log healthy, state permissions private, scope config present, skill files present, SKILL.md copies identical, operator sessions store valid, CI guard files consistent); `check-env` exits 0 with `runtime` and `binaryExecution` `verified`; `kill-switch status` reports `active: false` with no workers running; `check-scope` reports `decision.allowed: true` with reason `IN_SCOPE` for the `example.test` lab URL and `safety: "No network request was made."` The full expected output is in [docs/adapt-to-agent.md](docs/adapt-to-agent.md). If a command fails, record the exact command, exit code, and output; do not work around it by changing the target, the state directory, or the command.

   If you installed the package binary (`sentinel`, see the `bin` field in `package.json`), the same subcommands apply as `sentinel verify-install`.
5. Uninstall by following [docs/uninstall-restore.md](docs/uninstall-restore.md). Resolve any leased operator token and any armed kill-switch state first; the state directory (`~/workspace/sentinel-bounty/state/`) is kept by default. Do not delete an armed kill-switch state to finish faster.

For the full documentation list, see the [docs index](docs/README.md).

## Quick start: local-only checks

```sh
git clone <your-private-repository-url>
cd sentinel-bounty
npm test
node bin/sentinel.js check-env
node bin/sentinel.js check-scope --target examples/local-target.example.json --url https://app.example.test/docs
```

The example uses the reserved `example.test` domain. The scope command parses local JSON and a URL string only; it does not send a request to that URL.

To persist an environment report locally, use:

```sh
node bin/sentinel.js check-env --probe-dir storage --output storage/environment-report.json
```

`storage/` is intentionally ignored by Git.

For a local lab kill-switch, keep the presented reset token in a secure environment or vault and provision its SHA-256 digest separately; do not pass the token as a CLI argument:

```sh
node bin/sentinel.js kill-switch status
node bin/sentinel.js kill-switch audit-health
node bin/sentinel.js audit verify
node bin/sentinel.js kill-switch trigger --actor local-operator --reason "stop lab run"
SENTINEL_OPERATOR_RESET_TOKEN="provided-by-secure-vault" SENTINEL_OPERATOR_RESET_TOKEN_HASH_FILE="/secure/path/operator-reset-token.sha256" node bin/sentinel.js kill-switch reset --actor local-operator
SENTINEL_OPERATOR_RESET_TOKEN="current-token" SENTINEL_OPERATOR_NEW_RESET_TOKEN="replacement-token" SENTINEL_OPERATOR_RESET_TOKEN_HASH_FILE="/secure/path/operator-reset-token.sha256" node bin/sentinel.js kill-switch rotate-token --actor local-operator
SENTINEL_OPERATOR_RESET_TOKEN="current-token" SENTINEL_OPERATOR_RESET_TOKEN_HASH_FILE="/secure/path/operator-reset-token.sha256" node bin/sentinel.js kill-switch revoke-token --actor local-operator
```

The default state directory is `~/workspace/sentinel-bounty/state/`, outside the reinstallable skill directory. Reset remains fail-closed while another process has a live worker lease. Trigger/reset/rotation/revocation events are recorded in `audit.jsonl`; if a trigger audit append fails, the trigger still completes with a non-zero audit-integrity signal, while reset, rotation, and revocation require a healthy audit path first. Repair an unhealthy audit path before retrying reset; do not delete the active kill-switch state. Concurrent rotations are serialized. Token validity defaults to approximately 90 days with immediate invalidation on rotation. Every audit record carries a SHA-256 hash chained to the previous record (`sentinel audit verify` replays the chain and reports the first broken link with its file and line, exit 4 when broken; `sentinel audit export` dumps the whole retained trail as JSON/JSONL with a per-record chain status and a summary, exiting 0 even when records are broken — see [docs/audit-export-v1.md](docs/audit-export-v1.md); `sentinel audit retention` sets operator retention limits, enforced at rotation with every prune recorded by an `AUDIT_LOG_PRUNED` anchor — see [docs/audit-retention-v1.md](docs/audit-retention-v1.md); `sentinel status` gives one strictly read-only overview of the whole operator state (kill-switch, audit chain counts, scope targets, retention, verify-install, tools) — see [docs/status-v1.md](docs/status-v1.md)); see [docs/audit-integrity-v1.md](docs/audit-integrity-v1.md).

## Project layout

- `src/environment/` — local environment checker.
- `src/scope/` — target registration, default-deny scope matching, scope-decision explainability (`check-scope --explain`), and the persistent scope-target store (`sentinel scope add/remove/list`, `check-scope --store`, overridable default excluded paths via `default_excluded_paths`).
- `src/policy/` — local request governor.
- `src/detection/` — normalized finding record + lab-local detectors (Solidity, Rust, tainted-dataflow JS/Py/PHP, TypeScript async-race, secret/transport/crypto) behind a pluggable detector interface (`sentinel detect`); they run over local files/fixtures only, no scanner, no target.
- `src/analysis/` — rule-based finding validation, deduplication, evidence checklist, plus the offline r351–r359 hunter-methodology stages (router, asset/feature-flow graphs, hypothesis notebook, historical/bundle mining, heat-map selection, evidence pack, capability curriculum), each with a freeze-gated CLI in `scripts/`.
- `src/report/` — deterministic bug-bounty report generator (`sentinel report`), with platform templates loaded from `knowledge/report-templates/`.
- `skills/sentinel-bounty/SKILL.md` — source custom-skill contract, not an official Muse manifest.
- `policies/` and `schemas/` — design policies and data contracts.
- `docs/` — PoC, implementation, and sharing status. Full list: [docs index](docs/README.md). Adapting the skill to an agent platform: [adapt-to-agent](docs/adapt-to-agent.md). Removing it again: [uninstall-restore](docs/uninstall-restore.md).

## Sharing and Muse trial

Read [GitHub prototype readiness](docs/github-prototype-readiness.md) before sharing. A Muse agent may download this repository and run the local Node commands above. Custom-skill discovery has been observed when `SKILL.md` is placed at the installed skill directory's root, but the project cannot yet activate as an official verified Muse skill. That requires Meta's supported manifest format and a successful official integration invocation. To adapt the contract to an agent platform, follow [adapt-to-agent](docs/adapt-to-agent.md); to remove the skill again, follow [uninstall-restore](docs/uninstall-restore.md).

## License

Licensed under the [Apache License 2.0](LICENSE).
