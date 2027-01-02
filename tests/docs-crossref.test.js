'use strict';

// Docs cross-reference guard (round 76, Phase 7): the documentation
// lists drifted silently for several rounds (round 75 F4: the SKILL.md
// See-list lacked the filter/stats/helpers-export/generated-at-helper
// doc links from rounds 71-74, and the SKILL.md command code block
// lacked ten usage lines plus the --allow-mixed-targets/--verifier
// flags). These tests pin the cross-references so a future round that
// adds a doc or a command and forgets the lists fails here instead of
// drifting.
//
// What is asserted (and what is deliberately NOT asserted):
// - Every docs/*.md file is listed in the docs index (docs/README.md).
//   The repo README is NOT a full index by design: it names the key
//   docs in prose and defers the full list to the docs index, so the
//   guard asserts the README links the docs index instead of naming
//   every doc.
// - Every docs/report-*.md file is referenced in SKILL.md (the report
//   paragraph's See-list is where report docs live), except files in
//   the NO_SKILL_ANCHOR allowlist (the audit meta-doc).
// - Every `report <subcommand>` in the CLI help appears in SKILL.md.
// - The SKILL.md command code block is exactly the CLI help usage
//   lines (same set, same flags). The help goes to stderr.
// - Every docs/<x>.md reference in docs/, README.md, SKILL.md, and
//   CHANGELOG.md resolves to a file that exists.
// - Every backticked `sentinel ...` usage span in docs/*.md uses only
//   flags the CLI help defines. (Hypothetical flags named in plain
//   prose, e.g. a future `--where` filter, and non-sentinel flags
//   like `rsync --delete` are not in backticked sentinel spans, so
//   they do not trip this test.)
// - Every docs/*.md file is either referenced in SKILL.md or in the
//   explicit NO_SKILL_ANCHOR allowlist below, with a stated reason.
//   A new doc must get a SKILL.md anchor or an explicit allowlist
//   entry with a reason — it cannot drift silently.

const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const test = require('node:test');

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(__dirname, '..');
const DOCS_DIR = path.join(REPO_ROOT, 'docs');
const SKILL_MD = path.join(REPO_ROOT, 'skills', 'sentinel-bounty', 'SKILL.md');
const CLI = path.join(REPO_ROOT, 'bin', 'sentinel.js');

// Docs that have no SKILL.md anchor by deliberate decision, not by
// drift. Each entry states why; a doc added later must either gain a
// SKILL.md anchor or an entry here with a reason.
const NO_SKILL_ANCHOR = {
  // The index itself.
  'README.md': 'the docs index; it lists the docs, it is not listed by SKILL.md',
  // Meta-doc about this audit; no SKILL.md paragraph describes the docs audit.
  'report-docs-audit-v1.md': 'meta-doc about the docs cross-references; no SKILL.md paragraph describes the audit',
  // Dated snapshot, not operator reference.
  'implementation-status.md': 'phase-by-phase status snapshot as of 2026-11-21, not operator reference',
  'phase-tail-audit-v1.md': 'round-118 audit of the F2/F3/F7/F8 phase tail, not operator reference',
  // Sharing doc; linked from the repo README, its proper place.
  'github-prototype-readiness.md': 'sharing-readiness doc; linked from the repo README',
  // User-supplied lab evidence / PoC procedure; two capability docs are
  // already linked from the repo README.
  'muse-capability-evidence-2026-11-18.md': 'user-supplied lab evidence, not operator reference',
  'muse-capability-followup-2026-11-19.md': 'user-supplied lab evidence, not operator reference',
  'muse-capability-pgid-2026-11-20.md': 'user-supplied lab evidence, not operator reference',
  'muse-kill-switch-lab-evidence-2026-11-20.md': 'user-supplied lab evidence, not operator reference',
  'muse-wrapper-lab-followup-2026-11-20.md': 'user-supplied lab evidence, not operator reference',
  'muse-http-adapter-evidence-2026-11-21.md': 'user-supplied lab evidence, not operator reference',
  'muse-secure-vm-poc.md': 'PoC procedure; no SKILL.md paragraph describes the Secure VM feasibility study',
  // No SKILL.md paragraph describes the end-to-end pipeline as a whole.
  'pipeline-v1.md': 'end-to-end pipeline doc; no SKILL.md paragraph describes the pipeline as a whole',
  // Temporal/environmental CVSS metrics are not mentioned in SKILL.md prose.
  'cvss-temporal-environmental-v1.md': 'temporal/environmental metrics not mentioned in SKILL.md prose',
  // Lab HTTP adapter; no SKILL.md paragraph describes it.
  'local-http-adapter-v1.md': 'lab HTTP adapter; no SKILL.md paragraph describes it',
  // Implementer async-safety audit; no SKILL.md paragraph describes async safety.
  'pending-promise-audit-v1.md': 'implementer async-safety audit; no SKILL.md paragraph describes async safety',
  // Round-237 development doc; detector/gate behavior is described
  // in the detector docs and Track C standard, no SKILL.md anchor.
  'rust-context-pre-draft-gate-r237.md': 'round-237 development doc; no SKILL.md paragraph describes the round',
  // Round-238 development doc; no SKILL.md paragraph describes the round.
  'deployed-source-solana-harness-r238.md': 'round-238 development doc; no SKILL.md paragraph describes the round',
  'web2-evidence-fp11-r239.md': 'round-239 development doc; no SKILL.md paragraph describes the round',
  // Round-333..345 audit/development docs; no SKILL.md paragraph
  // describes the rounds (anchors restored round 345 after the
  // crossref guard was found actually failing 6/8 since r333).
  'gotranscript-hunting-r333.md': 'round-333 hunting doc; no SKILL.md paragraph describes the round',
  'glow-wallet-bundle-r334.md': 'round-334 bundle review doc; no SKILL.md paragraph describes the round',
  'probly-audit-r335.md': 'round-335 audit doc; no SKILL.md paragraph describes the round',
  'mattermost-audit-r336.md': 'round-336 audit doc; no SKILL.md paragraph describes the round',
  'mattermost-audit-r337.md': 'round-337 audit doc; no SKILL.md paragraph describes the round',
  'keeper-reaudit-r338.md': 'round-338 reaudit doc; no SKILL.md paragraph describes the round',
  'keeper-async-race-verify-r346.md': 'round-346 verification doc; behavior described in detection-ts-async-response-slot-race-v1.md',
  'exactly-reaudit-r339.md': 'round-339 reaudit doc; no SKILL.md paragraph describes the round',
  'metric-reaudit-r340.md': 'round-340 reaudit doc; no SKILL.md paragraph describes the round',
  'noirwallet-reaudit-r341.md': 'round-341 reaudit doc; no SKILL.md paragraph describes the round',
  'redstone-settle-reaudit-r342.md': 'round-342 reaudit doc; no SKILL.md paragraph describes the round',
  'ts-async-response-slot-race-alias-r345.md': 'round-345 detector doc; behavior described in detection-ts-async-response-slot-race-v1.md',
  'cake-com-recon-r347.md': 'round-347 recon doc; no SKILL.md paragraph describes the round',
  'cake-com-hunting-r348.md': 'round-348 hunting doc; no SKILL.md paragraph describes the round',
  'bnb-chain-audit-r349.md': 'round-349 audit doc; no SKILL.md paragraph describes the round',
  'patchstack-npm-audit-r350.md': 'round-350 audit doc; no SKILL.md paragraph describes the round',
  'target-condition-router-r351.md': 'round-351 router doc; behavior described in the doc itself, no SKILL.md paragraph yet',
  'asset-graph-r352.md': 'round-352 asset-graph doc; behavior described in the doc itself, no SKILL.md paragraph yet',
  'feature-flow-graph-r353.md': 'round-353 feature-flow-graph doc; behavior described in the doc itself, no SKILL.md paragraph yet',
  'hypothesis-notebook-r354.md': 'round-354 hypothesis-notebook doc; behavior described in the doc itself, no SKILL.md paragraph yet',
  'historical-surface-mining-r355.md': 'round-355 historical-surface-mining doc; behavior described in the doc itself, no SKILL.md paragraph yet',
  'bundle-artifact-miner-r356.md': 'round-356 bundle-artifact-miner doc; behavior described in the doc itself, no SKILL.md paragraph yet',
  'windows-portability-r479.md': 'round-479 Windows portability doc; behavior described in the doc itself, no SKILL.md paragraph yet',
  'js-methodology-r478.md': 'round-478 JS methodology doc; behavior described in the doc itself, no SKILL.md paragraph yet',
  'heat-map-selection-r357.md': 'round-357 heat-map-selection doc; behavior described in the doc itself, no SKILL.md paragraph yet',
  'evidence-pack-r358.md': 'round-358 evidence-pack doc; behavior described in the doc itself, no SKILL.md paragraph yet',
  'capability-curriculum-r359.md': 'round-359 capability-curriculum doc; behavior described in the doc itself and the repo README, no SKILL.md paragraph yet',
  'hostinger-recon-r363.md': 'round-363 recon doc; no SKILL.md paragraph describes the round',
  'go-fixture-r364.md': 'round-364 Go fixture/detector doc; behavior described in the doc itself and the detector header, no SKILL.md paragraph yet',
  'go-race-r365.md': 'round-365 Go race fixture/detector doc; behavior described in the doc itself and the detector header, no SKILL.md paragraph yet',
  'mobile-fixture-r366.md': 'round-366 mobile fixture/detector doc; behavior described in the doc itself and the detector header, no SKILL.md paragraph yet',
  'api-fixture-r367.md': 'round-367 API fixture/detector doc; behavior described in the doc itself and the detector header, no SKILL.md paragraph yet',
  'npm-fixture-r368.md': 'round-368 npm fixture/detector doc; behavior described in the doc itself and the detector header, no SKILL.md paragraph yet',
  'npm-field-recall-r369.md': 'round-369 npm field-recall doc; behavior described in the doc itself and the detector header, no SKILL.md paragraph yet',
  'go-field-recall-r370.md': 'round-370 Go field-recall doc; behavior described in the doc itself and the detector headers, no SKILL.md paragraph yet',
  'mobile-field-recall-r371.md': 'round-371 mobile field-recall doc; behavior described in the doc itself and the detector header, no SKILL.md paragraph yet',
  'api-field-recall-r372.md': 'round-372 api field-recall doc; behavior described in the doc itself and the detector header, no SKILL.md paragraph yet',
  'go-ssrf-xfunc-r373.md': 'round-373 Go SSRF cross-function taint doc; behavior described in the doc itself and the detector header, no SKILL.md paragraph yet',
  'porkbun-audit-r374.md': 'round-374 Porkbun audit pipeline doc; behavior described in the doc itself, no SKILL.md paragraph yet (index/allowlist added r375, crossref drift since r374)',
  'mobile-subshapes-r375.md': 'round-375 mobile subshape fixture doc; behavior described in the doc itself and the detector header, no SKILL.md paragraph yet',
  'mattermost-pipeline-r360.md': 'round-360 pipeline field-test doc; no SKILL.md paragraph describes the round',
  'gap-closure-r361.md': 'round-361 gap-closure doc; behavior described in the doc itself, no SKILL.md paragraph yet',
  // Round-385..430 audit/recon docs; no SKILL.md paragraph
  // describes the rounds (index/allowlist restored r431 after
  // the crossref guard was found failing 6/8 since r385).
  'brave-audit-r385.md': 'round-385 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r386.md': 'round-386 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r388.md': 'round-388 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r389.md': 'round-389 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r390.md': 'round-390 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r391.md': 'round-391 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r392.md': 'round-392 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r393.md': 'round-393 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r394.md': 'round-394 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r395.md': 'round-395 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r396.md': 'round-396 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r397.md': 'round-397 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r398.md': 'round-398 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r399.md': 'round-399 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r400.md': 'round-400 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r401.md': 'round-401 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r402.md': 'round-402 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r403.md': 'round-403 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r404.md': 'round-404 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r405.md': 'round-405 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r406.md': 'round-406 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r407.md': 'round-407 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r408.md': 'round-408 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r409.md': 'round-409 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r410.md': 'round-410 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r411.md': 'round-411 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r412.md': 'round-412 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r413.md': 'round-413 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r414.md': 'round-414 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r415.md': 'round-415 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r416.md': 'round-416 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-audit-r417.md': 'round-417 audit/recon doc; no SKILL.md paragraph describes the round',
  'brave-store-graphql-r387.md': 'round-387 audit/recon doc; no SKILL.md paragraph describes the round',
  'conflux-fluent-hub-audit-r423.md': 'round-423 audit/recon doc; no SKILL.md paragraph describes the round',
  'conflux-scan-confura-audit-r424.md': 'round-424 audit/recon doc; no SKILL.md paragraph describes the round',
  'conflux-sdk-audit-r422.md': 'round-422 audit/recon doc; no SKILL.md paragraph describes the round',
  'creek-audit-r430.md': 'round-430 audit/recon doc; no SKILL.md paragraph describes the round',
  'creek-recon-r429.md': 'round-429 audit/recon doc; no SKILL.md paragraph describes the round',
  'gobugfree-recon-r421.md': 'round-421 audit/recon doc; no SKILL.md paragraph describes the round',
  'goldfish-audit-r420.md': 'round-420 audit/recon doc; no SKILL.md paragraph describes the round',
  'guardian-defender-recon-r428.md': 'round-428 audit/recon doc; no SKILL.md paragraph describes the round',
  'macroscope-recon-r426.md': 'round-426 audit/recon doc; no SKILL.md paragraph describes the round',
  'skinclub-recon-r418.md': 'round-418 audit/recon doc; no SKILL.md paragraph describes the round',
  'socket-recon-r427.md': 'round-427 audit/recon doc; no SKILL.md paragraph describes the round',
  'stakelink-audit-r425.md': 'round-425 audit/recon doc; no SKILL.md paragraph describes the round',
  'sun-protocol-audit-r419.md': 'round-419 audit/recon doc; no SKILL.md paragraph describes the round',
  'go-field-recall-r431.md': 'round-431 Go field-recall repair doc; behavior described in the doc itself and the detector headers, no SKILL.md paragraph yet',
  // Round-439..475 docs; allowlist restored r476 after CI red.
  'avala-recon-r463.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'birdeye-recon-r455.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'bloomsbury-recon-r441.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'boss-stash-hunting-r446.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'boss-stash-recon-r445.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'crypto-craft-hunt-r475.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'crypto-craft-recon-r474.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'dangerzone-audit-r451.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'dangerzone-uji-r452.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'derive-v3-audit-r448.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'derive-v3-audit-r449.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'dzmm-hunting-r444.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'enzyme-onyx-recon-r459.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'finchippay-recon-r462.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'furlpay-recon-r457.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'furlpay-sandbox-hunt-r458.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'furlpay-sandbox-hunt-r461.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'gladia-recon-r450.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'grovex-recon-r464.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'highlightjs-erlang-redos-draft-r439.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'highlightjs-erlang-redos-r439.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'lead-x-lima-program-r469.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'loox-recon-r442.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'moveright-recon-r454.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'orca-scan-hunting-r465.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'orca-scan-hunting-r466.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'orca-scan-idor-r467.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'plyra-audit-r447.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'stakedao-recon-r440.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'target-search-r443.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'target-search-r453.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'target-search-r456.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'target-search-r460.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'trezor-closure-r473.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'trezor-recon-r470.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'trezor-suite-audit-r471.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'ci-crossref-repair-r476.md': 'round-476 CI repair doc; no SKILL.md paragraph describes the round',
  'trezor-suite-audit-r472.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r476, crossref drift since r439)',
  'notte-audit-r493.md': 'round-493 audit doc; no SKILL.md paragraph describes the round',
  // Round-480..492 docs; allowlist restored r494 after windows-test red (run 52814487226).
  'cryptorio-recon-r490.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'foxycart-closure-r491.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'foxycart-recon-r487.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'github-closure-r484.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'github-hunting-r481.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'github-hunting-r482.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'github-hunting-r483.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'github-recon-r480.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'recon-before-hunting-r504.md': 'round-504 rule doc; SKILL.md section Recon wajib sebelum hunting describes it',
  'recon-gates-r511.md': 'round-511 rule doc; SKILL.md section Recon wajib sebelum hunting describes it',
  'txflow-hunting-r516.md': 'round doc; no SKILL.md paragraph describes the round',
  'txflow-hunting-r515.md': 'round doc; no SKILL.md paragraph describes the round',
  'txflow-hunting-r514.md': 'round doc; no SKILL.md paragraph describes the round',
  'txflow-recon-audit-r513.md': 'round doc; no SKILL.md paragraph describes the round',
  'orbchain-full-audit-r512.md': 'round doc; no SKILL.md paragraph describes the round',
  'orbchain-reaudit-r510.md': 'round doc; no SKILL.md paragraph describes the round',
  'orbchain-authenticated-r509.md': 'round doc; no SKILL.md paragraph describes the round',
  'orbchain-hunting-r508.md': 'round doc; no SKILL.md paragraph describes the round',
  'orbchain-recon-r507.md': 'round doc; no SKILL.md paragraph describes the round',
  'target-search-r506.md': 'round doc; no SKILL.md paragraph describes the round',
  'swarm-audit-r505.md': 'round doc; no SKILL.md paragraph describes the round',
  'swarm-recon-r503.md': 'round doc; no SKILL.md paragraph describes the round',
  'target-search-r502.md': 'round doc; no SKILL.md paragraph describes the round',
  'vulscan-closure-r501.md': 'round doc; no SKILL.md paragraph describes the round',
  'vulscan-audit-r500.md': 'round doc; no SKILL.md paragraph describes the round',
  'vulscan-hunting-r499.md': 'round doc; no SKILL.md paragraph describes the round',
  'vulscan-recon-r498.md': 'round doc; no SKILL.md paragraph describes the round',
  'notte-recon-r492.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'threatdefence-hunting-r486.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'uupay-hunting-r485.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'ci-crossref-repair-r494.md': 'round doc; no SKILL.md paragraph describes the round (allowlist restored r494, crossref drift since r480)',
  'cve-duplicate-index-r495.md': 'round-495 adaptation doc; no SKILL.md paragraph describes the round',
  'cve-enrichment-r496.md': 'round-496 adaptation doc; no SKILL.md paragraph describes the round',
  'nuclei-template-metadata-r497.md': 'round-497 adaptation doc; no SKILL.md paragraph describes the round',
};

async function listDocs() {
  const entries = await fs.readdir(DOCS_DIR);
  return entries.filter((name) => name.endsWith('.md')).sort();
}

async function readSkill() {
  return fs.readFile(SKILL_MD, 'utf8');
}

async function cliHelp() {
  // --help writes the usage block to stderr and exits 1 (the CLI's
  // usage-error path); the text is what matters here, not the code.
  try {
    const { stdout, stderr } = await execFileAsync('node', [CLI, '--help']);
    return `${stdout}\n${stderr}`;
  } catch (error) {
    return `${error.stdout || ''}\n${error.stderr || ''}`;
  }
}

function helpUsageLines(helpText) {
  return helpText
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.startsWith('sentinel '))
    .map((line) => line.replace(/\s+/g, ' '));
}

function skillCodeBlockLines(skillText) {
  const blocks = [...skillText.matchAll(/```text\n([\s\S]*?)```/g)];
  assert.equal(blocks.length, 1, 'expected exactly one ```text code block in SKILL.md');
  return blocks[0][1]
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.startsWith('sentinel '))
    .map((line) => line.replace(/\s+/g, ' '));
}

test('docs index: every docs/*.md file is listed in docs/README.md', async () => {
  const docs = await listDocs();
  const index = await fs.readFile(path.join(DOCS_DIR, 'README.md'), 'utf8');
  const listed = new Set([...index.matchAll(/\]\(([a-z0-9\-]+\.md)\)/g)].map((m) => m[1]));
  const missing = docs.filter((name) => name !== 'README.md' && !listed.has(name));
  assert.deepEqual(missing, [], `docs not listed in docs/README.md: ${missing.join(', ')}`);
  const dangling = [...listed].filter((name) => !docs.includes(name));
  assert.deepEqual(dangling, [], `docs/README.md lists files that do not exist: ${dangling.join(', ')}`);
});

test('repo README links the docs index', async () => {
  const readme = await fs.readFile(path.join(REPO_ROOT, 'README.md'), 'utf8');
  assert.match(readme, /docs\/README\.md/, 'README.md must link docs/README.md (the full docs index)');
});

test('SKILL.md references every docs/report-*.md file', async () => {
  const docs = await listDocs();
  const skill = await readSkill();
  const reportDocs = docs.filter(
    (name) => name.startsWith('report-') && !(name in NO_SKILL_ANCHOR),
  );
  const missing = reportDocs.filter((name) => !skill.includes(`docs/${name}`));
  assert.deepEqual(missing, [], `report docs not referenced in SKILL.md: ${missing.join(', ')}`);
});

test('SKILL.md mentions every report subcommand in the CLI help', async () => {
  const helpText = await cliHelp();
  const skill = await readSkill();
  const subcommands = new Set();
  for (const line of helpUsageLines(helpText)) {
    const m = line.match(/^sentinel report ([a-z]+) /);
    if (m) subcommands.add(m[1]);
  }
  assert.ok(subcommands.size > 0, 'expected report subcommands in CLI help');
  const missing = [...subcommands].filter((sub) => !skill.includes(`sentinel report ${sub}`));
  assert.deepEqual(missing, [], `report subcommands missing from SKILL.md: ${missing.join(', ')}`);
});

test('SKILL.md command code block matches the CLI help usage lines', async () => {
  const helpText = await cliHelp();
  const skill = await readSkill();
  const expected = [...new Set(helpUsageLines(helpText))].sort();
  const actual = [...new Set(skillCodeBlockLines(skill))].sort();
  assert.deepEqual(actual, expected, 'SKILL.md code block must list exactly the CLI help usage lines');
});

test('every docs/<x>.md reference resolves to an existing file', async () => {
  const docs = await listDocs();
  const existing = new Set(docs);
  const files = [
    path.join(REPO_ROOT, 'README.md'),
    SKILL_MD,
    path.join(REPO_ROOT, 'CHANGELOG.md'),
    ...docs.map((name) => path.join(DOCS_DIR, name)),
  ];
  const broken = [];
  for (const file of files) {
    const text = await fs.readFile(file, 'utf8');
    for (const ref of [...text.matchAll(/docs\/([a-z0-9\-]+\.md)/g)].map((m) => m[1])) {
      if (!existing.has(ref)) broken.push(`${path.basename(file)}: docs/${ref}`);
    }
    // Relative links inside docs/ (e.g. [x](other-doc.md), [../README.md]).
    if (file.startsWith(DOCS_DIR)) {
      for (const ref of [...text.matchAll(/\]\(([^)]+)\)/g)].map((m) => m[1])) {
        const target = ref.split('#')[0];
        if (!target || /^(https?:|mailto:)/.test(target)) continue;
        const resolved = path.normalize(path.join(DOCS_DIR, target));
        try {
          await fs.stat(resolved);
        } catch {
          broken.push(`${path.basename(file)}: ${target}`);
        }
      }
    }
  }
  assert.deepEqual(broken, [], `broken doc references: ${broken.join('; ')}`);
});

test('backticked sentinel usage spans in docs use only real CLI flags', async () => {
  const helpText = await cliHelp();
  const helpFlags = new Set([...helpText.matchAll(/--[a-z][a-z0-9\-]*/g)].map((m) => m[0]));
  const docs = await listDocs();
  const bad = [];
  for (const name of docs) {
    const text = await fs.readFile(path.join(DOCS_DIR, name), 'utf8');
    for (const span of [...text.matchAll(/`([^`]*sentinel [^`]*)`/g)].map((m) => m[1])) {
      for (const flag of [...span.matchAll(/--[a-z][a-z0-9\-]*/g)].map((m) => m[0])) {
        if (!helpFlags.has(flag)) bad.push(`${name}: ${flag} in \`${span.slice(0, 80)}\``);
      }
    }
  }
  assert.deepEqual(bad, [], `unknown flags in docs usage spans: ${bad.join('; ')}`);
});

test('every docs/*.md file has a SKILL.md anchor or an explicit allowlist entry', async () => {
  const docs = await listDocs();
  const skill = await readSkill();
  const unanchored = docs.filter((name) => !skill.includes(`docs/${name}`) && !(name in NO_SKILL_ANCHOR));
  assert.deepEqual(
    unanchored,
    [],
    `docs with neither a SKILL.md anchor nor an allowlist reason: ${unanchored.join(', ')}`,
  );
  const staleAllowlist = Object.keys(NO_SKILL_ANCHOR).filter((name) => !docs.includes(name));
  assert.deepEqual(staleAllowlist, [], `allowlist entries with no such doc: ${staleAllowlist.join(', ')}`);
});
