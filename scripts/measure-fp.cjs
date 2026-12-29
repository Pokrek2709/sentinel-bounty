require('./freeze-gate.cjs').freezeGate('measure-fp.cjs'); // r324 emergency-stop freeze
// FP-sweep harness (round 171, G-20, Track A).
//
// Runs EVERY registered detector in-process over the 118-file
// clean-code set from round 153 (the six audited-clean targets:
// Merkl, Aave, Ethena, Lido, UsualM, SSV) and writes the raw
// findings as JSON. Node stdlib only. No network, no signing, no
// submission, no live target.
//
// This script exists because the FP sweeps of rounds 153-167 only
// ever lived in /tmp and were wiped by every VM restart. The set
// reconstruction below is the persistent source of truth for the
// 118-file set; a later round re-runs this script instead of
// re-deriving the set from audit docs.
//
// File-set reconstruction (source of truth: the audit docs and
// the fetched trees under ~/workspace/sentinel-bounty/):
//   - merkl  (2):  top-level *.sol in r127-fetched/
//   - aave   (14): top-level *.sol in r131-fetched/
//   - ethena (6):  top-level *.sol in r138-fetched/
//   - lido   (53): scope53.json entries (repo + path) under
//     r145-fetched/ — the Cyfrin-audit §6 scope, verified
//     against the aggregate root in round 145
//   - usual  (3):  the 3 audited UsualM sources named in
//     docs-archive/usual-usualm-audit-r140.md — src/usual/UsualM.sol,
//     src/usual/UsualMV2.sol, src/oracle/NAVProxyMPriceFeed.sol
//     under r140-fetched/usual-m/ (the 6 interfaces, 4 deploy/
//     upgrade scripts, and 13 test files in that tree are NOT
//     in the set)
//   - ssv    (40): recursive *.sol under r142-fetched/ssv/
//     contracts/ — the 40 audited source files named in
//     docs-archive/ssv-network-audit-r142.md (contracts/test/ and the
//     foundry cache/ trees are NOT in the set)
//
// FAIL LOUDLY: the script prints the file list per target with
// counts and exits non-zero with a named error when the total is
// not 118, when any per-target count differs from the expected
// count above, or when any reconstructed file is missing from
// disk. A sweep over a wrong set is worse than no sweep: the FP
// rate is only comparable across rounds when the set is identical.
//
// Detector list: derived from src/detection/detector.js by
// parsing its `if (spec === 'name')` branches, so a detector
// registered later (for example solidity-digest-scope in round
// 171) is swept automatically once it lands. 'stub' is excluded:
// it is not a detector, it emits one finding per record by
// construction. Every parsed name is resolved through
// getDetector up front; an unresolvable name is a harness error.
//
// Detector input: one record per (detector, file), mirroring
// scripts/measure-recall.cjs:
//   { content, filename: '<target>/<relpath>',
//     session_id: 'measure-fp', target_id: '<target>',
//     asset_id: '<relpath>' }
// passed as the input and as the defaults to runDetector from
// src/detection/detector.js. The language field is left unset,
// exactly as in the recall harness.
//
// Record bundling (round 190, F-01): the detectors that
// consume a live file index (solidity-access-control and
// solidity-unprotected-initializer — the V9 fresh-key and V10
// hash-commitment rules need sibling files to resolve base
// contracts and library calls; solidity-rounding since
// round 200 — its constant folder resolves imported
// file-level constants, e.g. SSV's DEFAULT_EB_PER_VALIDATOR
// = 32 ether divided by 1 ether) receive the target's whole
// file set as a serializable `files: [{ filename, content }]`
// bundle on the record, with filenames in the same
// '<target>/<relpath>' display form so relative imports
// resolve. Every other detector gets the single-file record
// exactly as before, so their counts stay comparable across
// rounds. Bundling can only SUPPRESS findings (the index
// lets a rule prove a write safe); a bundled run that adds
// a finding is a harness bug, and the comparison step in
// the round report checks the after-set is a subset of the
// before-set. The r188/r189 sweeps were single-file; their
// counts are NOT directly comparable to a bundled run — the
// report states both numbers (single-file 22, bundled 21)
// with the reason.
//
// Bundle definition change (round 201, user-approved metric
// decision): the bundle is no longer the swept set alone.
// It also carries INTERFACE CONTEXT files — every
// `interfaces/*.sol` under the target's source tree
// (recursive, excluding mocks/test/node_modules), deduped
// against the swept set — as record.files context only.
// Context files are NOT swept: the swept set stays 118
// files and invocations stay 118 x detectors, so only the
// bundled detectors see more context. This closes the gap
// pinned in round 190: the Lido bundle was the 53 scope
// files only, `lend/src/interfaces/` was absent, the
// cross-file `MarketParamsLib.id()` resolution failed
// closed on the incomplete import graph, and the four
// LidoLend `_accrueInterest` findings stayed open in the
// sweep even though the same rule closes them on the
// complete clones tree (capability-report-r190.md). The
// Lido interface context comes from the complete clones
// tree (`r145-clones/<repo>/src/**/interfaces/`); the 53
// scope files in that tree are byte-identical to the
// fetched scope copies (verified round 201), so the
// context is the same source line as the swept set.
// Comparability: FP counts from round 201 on use the
// interface-context bundle; counts from rounds 190-200
// used the swept-set-only bundle. The two definitions are
// NOT directly comparable — round reports state both
// numbers, and `--no-interface-context` reproduces the
// legacy (round 190-200) bundle definition exactly.
//
// HONESTY: the numbers this script reports are FINDINGS, not
// false positives. A finding on clean code is unjudged until a
// human reads it against the file — only a manual verdict can
// call it a false positive (see docs/corpus-v1.md, "Unknown is
// not a false positive"). The reported rate is therefore named
// `findings_per_100_invocations`, never "FP rate". The r167
// baseline (30 findings over 5,428 invocations, 0.54 per 100)
// is a JUDGED number from that round's manual review; compare
// this script's raw count against it only after the same manual
// review pass.
//
// Usage:
//   node scripts/measure-fp.cjs --out <path> [--fetched-root <dir>]
//   node scripts/measure-fp.cjs --list-files [--fetched-root <dir>]
//   node scripts/measure-fp.cjs --out <path> --detector <name>
//   node scripts/measure-fp.cjs --out <path> --no-interface-context
//   node scripts/measure-fp.cjs --help
//
// With no --out, the JSON goes to stdout and the table to stderr,
// so stdout stays pure JSON for piping. With --out <path>, the
// JSON goes to that file and the table goes to stdout.
// Exit 0 when the sweep runs. Exit 1 means the harness itself
// failed (file set not 118, a file missing, an unknown detector,
// output file unwritable). Exit 2 means bad usage.

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { getDetector, runDetector } = require('../src/detection/detector');

const SESSION_ID = 'measure-fp';
const EXPECTED_TOTAL = 118;

// Detectors that consume a live file index and therefore
// receive the target's `files` bundle on the record
// (round 190, F-01; solidity-rounding added round 200,
// solidity-unchecked-erc20-transfer added round 202 —
// its revert proof resolves the token implementation in
// the bundle; solidity-parallel-array-length added
// round 257 — its cross-file library-validator guard
// resolves in the bundle; see the header). Every other
// detector gets
// the single-file record as before.
const INDEX_CONSUMING_DETECTORS = new Set([
  'solidity-access-control',
  'solidity-unprotected-initializer',
  'solidity-rounding',
  'solidity-unchecked-erc20-transfer',
  'solidity-parallel-array-length',
]);

// Per-target expected counts. The reconstruction for each target
// must yield exactly this many files, or the run refuses.
const EXPECTED_COUNTS = {
  merkl: 2,
  aave: 14,
  ethena: 6,
  lido: 53,
  usual: 3,
  ssv: 40,
};

// The 3 audited UsualM sources (docs-archive/usual-usualm-audit-r140.md,
// "Files audited (source, 797 lines)"), relative to
// <fetched-root>/r140-fetched/usual-m/.
const USUAL_FILES = [
  'src/usual/UsualM.sol',
  'src/usual/UsualMV2.sol',
  'src/oracle/NAVProxyMPriceFeed.sol',
];

// Interface-context bundle files (round 201, see the header):
// per-target roots under the fetched root, searched
// recursively for `interfaces/*.sol` (excluding mocks, test,
// and node_modules directories). `relBase` is the directory
// the display relpath is computed from, chosen so a context
// file's '<target>/<rel>' name sits in the same namespace as
// the swept files and relative imports resolve. Lido's
// context comes from the complete clones tree because the
// fetched scope tree holds only the 53 scope files; its
// relpaths keep the '<repo>/src/...' scope form. SSV's
// interfaces are already in the swept set (recursive
// contracts/), so dedupe leaves it zero context files.
const INTERFACE_CONTEXT_ROOTS = {
  merkl: [{ dir: 'r127-fetched', relBase: 'r127-fetched' }],
  aave: [{ dir: 'r131-fetched', relBase: 'r131-fetched' }],
  ethena: [{ dir: 'r138-fetched', relBase: 'r138-fetched' }],
  lido: [
    { dir: 'r145-clones/lend/src', relBase: 'r145-clones' },
    { dir: 'r145-clones/lend-markets/src', relBase: 'r145-clones' },
    { dir: 'r145-clones/lend-irm/src', relBase: 'r145-clones' },
  ],
  usual: [{ dir: 'r140-fetched/usual-m/src', relBase: 'r140-fetched/usual-m' }],
  ssv: [{ dir: 'r142-fetched/ssv/contracts', relBase: 'r142-fetched/ssv/contracts' }],
};

// Pinned interface-context counts (round 201), checked like
// EXPECTED_COUNTS: a changed tree fails loudly instead of
// silently sweeping under a different bundle definition.
const EXPECTED_CONTEXT_COUNTS = {
  merkl: 0,
  aave: 0,
  ethena: 0,
  lido: 26,
  usual: 6,
  ssv: 0,
};

const DEFAULT_FETCHED_ROOT = path.resolve(__dirname, '..', '..', '..', 'sentinel-bounty');

function fail(message) {
  throw new Error(`MEASURE_FP_HARNESS: ${message}`);
}

function listTopLevelSol(dir) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    fail(`fetched directory not found: ${dir}.`);
  }
  return entries
    .filter((entry) => entry.isFile() && entry.name.endsWith('.sol'))
    .map((entry) => entry.name)
    .sort();
}

function listRecursiveSol(dir) {
  const found = [];
  const walk = (current) => {
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      fail(`fetched directory not found: ${current}.`);
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile() && entry.name.endsWith('.sol')) found.push(full);
    }
  };
  walk(dir);
  return found.sort();
}

// Collect one target's interface-context files (round 201):
// every `interfaces/*.sol` under the target's context roots,
// excluding mocks/test/node_modules, deduped against the
// swept relpaths. Returns [{ rel, abs }] sorted by rel. A
// missing context root fails loudly — sweeping under a
// silently smaller bundle is exactly the round-190 gap this
// definition change closes.
function collectInterfaceContextFiles(fetchedRoot, targetName, sweptRels) {
  const roots = INTERFACE_CONTEXT_ROOTS[targetName];
  if (!roots) fail(`no interface-context roots defined for target ${targetName}.`);
  const swept = new Set(sweptRels);
  const found = new Map();
  const skipDirs = new Set(['mocks', 'test', 'node_modules', '.git']);
  for (const root of roots) {
    const dir = path.join(fetchedRoot, root.dir);
    const relBase = path.join(fetchedRoot, root.relBase);
    if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
      fail(`target ${targetName}: interface-context root not found: ${dir}.`);
    }
    const walk = (current) => {
      for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
        const full = path.join(current, entry.name);
        if (entry.isDirectory()) {
          if (!skipDirs.has(entry.name)) walk(full);
        } else if (
          entry.isFile()
          && entry.name.endsWith('.sol')
          && path.basename(path.dirname(full)) === 'interfaces'
        ) {
          const rel = path.relative(relBase, full).split(path.sep).join('/');
          if (!swept.has(rel) && !found.has(rel)) found.set(rel, { rel, abs: full });
        }
      }
    };
    walk(dir);
  }
  return [...found.values()].sort((a, b) => a.rel.localeCompare(b.rel));
}

// Reconstruct the 118-file set from the fetched trees. Returns
// { targets: { name: { dir, files: [{ rel, abs }],
// contextFiles: [{ rel, abs }] } }, total }. Every target
// count is checked against EXPECTED_COUNTS, every context
// count against EXPECTED_CONTEXT_COUNTS (unless
// options.interfaceContext is false — the legacy round
// 190-200 bundle definition, which carries no context), and
// every file is checked to exist; any mismatch throws.
function reconstructFileSet(fetchedRoot, options = {}) {
  const interfaceContext = options.interfaceContext !== false;
  const targets = {};

  const addTarget = (name, dir, relPaths) => {
    const files = relPaths.map((rel) => {
      const abs = path.join(dir, rel);
      if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
        fail(`target ${name}: reconstructed file missing on disk: ${abs}.`);
      }
      return { rel, abs };
    });
    if (files.length !== EXPECTED_COUNTS[name]) {
      fail(
        `target ${name}: reconstructed ${files.length} files, expected ${EXPECTED_COUNTS[name]}. `
        + 'The fetched tree changed or the reconstruction is wrong; refusing to sweep a wrong set.',
      );
    }
    targets[name] = { dir, files };
  };

  addTarget('merkl', path.join(fetchedRoot, 'r127-fetched'), listTopLevelSol(path.join(fetchedRoot, 'r127-fetched')));
  addTarget('aave', path.join(fetchedRoot, 'r131-fetched'), listTopLevelSol(path.join(fetchedRoot, 'r131-fetched')));
  addTarget('ethena', path.join(fetchedRoot, 'r138-fetched'), listTopLevelSol(path.join(fetchedRoot, 'r138-fetched')));

  // Lido: scope53.json is the r145 scope table (repo + path per
  // file). The file itself lives in the fetched tree, so a scope
  // entry that points nowhere fails the existence check above.
  const scopePath = path.join(fetchedRoot, 'r145-fetched', 'scope53.json');
  let scope;
  try {
    scope = JSON.parse(fs.readFileSync(scopePath, 'utf8'));
  } catch {
    fail(`cannot read Lido scope table: ${scopePath}.`);
  }
  if (!Array.isArray(scope)) fail(`Lido scope table is not an array: ${scopePath}.`);
  const lidoDir = path.join(fetchedRoot, 'r145-fetched');
  const lidoFiles = scope.map((entry) => {
    if (!entry || typeof entry.repo !== 'string' || typeof entry.path !== 'string') {
      fail(`Lido scope table holds a malformed entry: ${JSON.stringify(entry)}.`);
    }
    const abs = path.join(lidoDir, entry.repo, entry.path);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
      fail(`target lido: reconstructed file missing on disk: ${abs}.`);
    }
    return { rel: `${entry.repo}/${entry.path}`, abs };
  });
  if (lidoFiles.length !== EXPECTED_COUNTS.lido) {
    fail(`target lido: reconstructed ${lidoFiles.length} files, expected ${EXPECTED_COUNTS.lido}.`);
  }
  targets.lido = { dir: lidoDir, files: lidoFiles };

  addTarget('usual', path.join(fetchedRoot, 'r140-fetched', 'usual-m'), USUAL_FILES);

  const ssvDir = path.join(fetchedRoot, 'r142-fetched', 'ssv', 'contracts');
  const ssvAbs = listRecursiveSol(ssvDir);
  const ssvFiles = ssvAbs.map((abs) => {
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
      fail(`target ssv: reconstructed file missing on disk: ${abs}.`);
    }
    return { rel: path.relative(ssvDir, abs).split(path.sep).join('/'), abs };
  });
  if (ssvFiles.length !== EXPECTED_COUNTS.ssv) {
    fail(`target ssv: reconstructed ${ssvFiles.length} files, expected ${EXPECTED_COUNTS.ssv}.`);
  }
  targets.ssv = { dir: ssvDir, files: ssvFiles };

  // Interface-context bundle files (round 201). Collected
  // after the swept set so dedupe can exclude files already
  // swept (SSV). Legacy mode carries none, reproducing the
  // round 190-200 bundle exactly.
  for (const [name, target] of Object.entries(targets)) {
    target.contextFiles = interfaceContext
      ? collectInterfaceContextFiles(fetchedRoot, name, target.files.map((file) => file.rel))
      : [];
    if (interfaceContext && target.contextFiles.length !== EXPECTED_CONTEXT_COUNTS[name]) {
      fail(
        `target ${name}: reconstructed ${target.contextFiles.length} interface-context files, `
        + `expected ${EXPECTED_CONTEXT_COUNTS[name]}. The fetched/clones tree changed or the `
        + 'reconstruction is wrong; refusing to sweep under a different bundle definition.',
      );
    }
  }

  const total = Object.values(targets).reduce((sum, target) => sum + target.files.length, 0);
  if (total !== EXPECTED_TOTAL) {
    fail(`reconstructed ${total} files, expected ${EXPECTED_TOTAL}. Refusing to sweep a wrong set.`);
  }
  return { targets, total, interfaceContext };
}

// Detector names, parsed from the getDetector branches in
// src/detection/detector.js. 'stub' is excluded (see header).
function discoverDetectors() {
  const detectorPath = path.join(__dirname, '..', 'src', 'detection', 'detector.js');
  let source;
  try {
    source = fs.readFileSync(detectorPath, 'utf8');
  } catch {
    fail(`cannot read detector registry: ${detectorPath}.`);
  }
  const names = [];
  const pattern = /if \(spec === '([^']+)'\)/g;
  let match;
  while ((match = pattern.exec(source)) !== null) {
    if (match[1] !== 'stub' && !names.includes(match[1])) names.push(match[1]);
  }
  if (names.length === 0) fail('no detector names parsed from src/detection/detector.js.');
  return names.sort();
}

function resolveDetectors(names) {
  const detectors = new Map();
  for (const name of names) {
    let resolved;
    try {
      resolved = getDetector(name);
    } catch (error) {
      fail(`detector ${JSON.stringify(name)} is not known: ${error.message}`);
    }
    if (resolved === null || typeof resolved.detector !== 'function') {
      fail(`detector ${JSON.stringify(name)} resolved to no detector function.`);
    }
    detectors.set(name, resolved.detector);
  }
  return detectors;
}

// Numeric evidence lines of one finding, for the text table.
function findingLines(finding) {
  const lines = new Set();
  const evidence = finding && Array.isArray(finding.evidence) ? finding.evidence : [];
  for (const entry of evidence) {
    if (entry && typeof entry === 'object' && Number.isInteger(entry.line)) lines.add(entry.line);
  }
  return [...lines].sort((a, b) => a - b);
}

function measureFp(fileSet, detectors) {
  const findings = [];
  const detectorErrors = [];
  const perFile = [];
  const byDetector = new Map();
  const byTarget = new Map();
  let invocations = 0;
  let skipped = 0;

  for (const [detectorName, detectorFn] of detectors) {
    byDetector.set(detectorName, { detector: detectorName, invocations: 0, skipped: 0, findings: 0, errors: 0 });
  }
  for (const targetName of Object.keys(fileSet.targets)) {
    byTarget.set(targetName, {
      target: targetName,
      files: fileSet.targets[targetName].files.length,
      context_files: (fileSet.targets[targetName].contextFiles || []).length,
      invocations: 0,
      skipped: 0,
      findings: 0,
      errors: 0,
    });
  }

  for (const [targetName, target] of Object.entries(fileSet.targets)) {
    // The target's whole file set plus its interface-context
    // files (round 201), read once, as the serializable
    // `files` bundle for the index-consuming detectors.
    // Filenames use the display form '<target>/<relpath>' so
    // relative imports resolve inside the bundle exactly as
    // they do on disk. Context files ride in the bundle
    // only; they are never swept themselves.
    const bundle = [...target.files, ...(target.contextFiles || [])].map((file) => ({
      filename: `${targetName}/${file.rel}`,
      content: fs.readFileSync(file.abs, 'utf8'),
    }));
    const contentByRel = new Map(
      target.files.map((file, index) => [file.rel, bundle[index].content]),
    );
    for (const file of target.files) {
      const content = contentByRel.get(file.rel);
      const displayFile = `${targetName}/${file.rel}`;
      let fileFindings = 0;
      let fileSkipped = 0;
      let fileErrors = 0;
      for (const [detectorName, detectorFn] of detectors) {
        const ids = { session_id: SESSION_ID, target_id: targetName, asset_id: file.rel };
        const bundled = INDEX_CONSUMING_DETECTORS.has(detectorName);
        const record = { content, filename: displayFile, ...ids };
        if (bundled) record.files = bundle;
        let result;
        try {
          result = runDetector(detectorFn, record, ids);
        } catch (error) {
          // runDetector already converts detector throws into an
          // errors[] entry; reaching here means the harness call
          // itself failed, which is still recorded, not fatal.
          result = { findings: [], skipped: 0, errors: [`harness error: ${error.message}`], error: error.message };
        }
        invocations += 1;
        byDetector.get(detectorName).invocations += 1;
        byTarget.get(targetName).invocations += 1;
        const runSkipped = Number.isInteger(result.skipped) ? result.skipped : 0;
        skipped += runSkipped;
        fileSkipped += runSkipped;
        byDetector.get(detectorName).skipped += runSkipped;
        byTarget.get(targetName).skipped += runSkipped;
        const runErrors = Array.isArray(result.errors) ? result.errors : [];
        if (runErrors.length > 0 || result.error) {
          fileErrors += 1;
          byDetector.get(detectorName).errors += 1;
          byTarget.get(targetName).errors += 1;
          detectorErrors.push({
            detector: detectorName,
            target: targetName,
            file: displayFile,
            error: result.error || runErrors.join('; '),
          });
        }
        const runFindings = Array.isArray(result.findings) ? result.findings : [];
        fileFindings += runFindings.length;
        byDetector.get(detectorName).findings += runFindings.length;
        byTarget.get(targetName).findings += runFindings.length;
        for (const finding of runFindings) {
          findings.push({
            detector: detectorName,
            target: targetName,
            file: displayFile,
            lines: findingLines(finding),
            finding_id: finding && typeof finding.finding_id === 'string' ? finding.finding_id : null,
            title: finding && typeof finding.title === 'string' ? finding.title : null,
            bundled,
            finding,
          });
        }
      }
      perFile.push({
        target: targetName,
        file: displayFile,
        content_chars: content.length,
        findings: fileFindings,
        skipped: fileSkipped,
        errors: fileErrors,
      });
    }
  }

  const totalFindings = findings.length;
  return {
    script: 'scripts/measure-fp.cjs',
    generated_at: new Date().toISOString(),
    fetched_root: fileSet.fetchedRoot,
    targets: Object.fromEntries(
      Object.entries(fileSet.targets).map(([name, target]) => [
        name,
        {
          count: target.files.length,
          files: target.files.map((file) => `${name}/${file.rel}`),
          context_count: (target.contextFiles || []).length,
          context_files: (target.contextFiles || []).map((file) => `${name}/${file.rel}`),
        },
      ]),
    ),
    detectors: [...detectors.keys()].sort(),
    // Methodology note (rounds 190/201): the detectors in
    // INDEX_CONSUMING_DETECTORS received the target's
    // `files` bundle (swept set plus, since round 201,
    // interface-context files); the rest ran single-file.
    // A bundled run is comparable to a single-file run only
    // through the finding-id subset check (bundling
    // suppresses, never adds), and round-201 counts are not
    // directly comparable to round 190-200 counts — the
    // bundle definition changed (see the header).
    record_bundling: {
      bundled_detectors: [...INDEX_CONSUMING_DETECTORS].sort(),
      interface_context: fileSet.interfaceContext !== false,
      definition: fileSet.interfaceContext !== false
        ? 'round-201: bundle = swept set + interfaces/*.sol context files (not swept)'
        : 'legacy round 190-200: bundle = swept set only (--no-interface-context)',
      note: 'solidity-access-control, solidity-parallel-array-length, solidity-rounding, solidity-unchecked-erc20-transfer, and solidity-unprotected-initializer received record.files (the target file set plus interface-context files unless legacy mode); all other detectors ran single-file as before.',
    },
    totals: {
      files: fileSet.total,
      detectors: detectors.size,
      invocations,
      skipped,
      findings: totalFindings,
      detector_errors: detectorErrors.length,
    },
    // Unjudged findings per 100 invocations — NOT an FP rate.
    // See the header: only a manual verdict turns a finding
    // on clean code into a false positive.
    findings_per_100_invocations: invocations === 0 ? null : (totalFindings / invocations) * 100,
    by_detector: [...byDetector.values()].sort((a, b) => b.findings - a.findings || a.detector.localeCompare(b.detector)),
    by_target: [...byTarget.values()],
    per_file: perFile,
    findings,
    detector_errors: detectorErrors,
  };
}

function renderTable(result) {
  const lines = [];
  lines.push('FP sweep (unjudged findings on the 118-file clean-code set)');
  lines.push(`files ${result.totals.files} | detectors ${result.totals.detectors} | invocations ${result.totals.invocations} | skipped ${result.totals.skipped}`);
  lines.push(`findings ${result.totals.findings} | findings per 100 invocations ${result.findings_per_100_invocations === null ? 'n/a' : result.findings_per_100_invocations.toFixed(2)} (UNJUDGED — not an FP rate) | detector errors ${result.totals.detector_errors}`);
  if (result.record_bundling) {
    lines.push(`record bundling: ${result.record_bundling.bundled_detectors.join(', ')} received record.files (${result.record_bundling.definition}); all other detectors single-file.`);
  }
  lines.push('');
  lines.push('per target:');
  for (const row of result.by_target) {
    lines.push(`  ${row.target} files=${row.files} context_files=${row.context_files} invocations=${row.invocations} skipped=${row.skipped} findings=${row.findings} errors=${row.errors}`);
  }
  lines.push('');
  lines.push('per detector (findings > 0, then zero-finding detectors):');
  for (const row of result.by_detector) {
    lines.push(`  ${row.detector} invocations=${row.invocations} skipped=${row.skipped} findings=${row.findings} errors=${row.errors}`);
  }
  lines.push('');
  if (result.findings.length === 0) {
    lines.push('findings: none.');
  } else {
    lines.push('findings (detector | file:line | finding_id | title):');
    for (const entry of result.findings) {
      const where = entry.lines.length > 0 ? `${entry.file}:${entry.lines.join(',')}` : entry.file;
      lines.push(`  ${entry.detector} | ${where} | ${entry.finding_id || '-'} | ${entry.title || '-'}`);
    }
  }
  if (result.detector_errors.length > 0) {
    lines.push('');
    lines.push(`detector errors: ${result.detector_errors.length} (first 20; full list in the JSON output)`);
    for (const entry of result.detector_errors.slice(0, 20)) {
      lines.push(`  ${entry.detector} | ${entry.file} | ${entry.error}`);
    }
    if (result.detector_errors.length > 20) {
      lines.push(`  ... and ${result.detector_errors.length - 20} more (see JSON).`);
    }
  }
  return lines.join('\n') + '\n';
}

function renderFileList(fileSet) {
  const lines = [];
  lines.push('FP file set (reconstructed from the fetched trees):');
  for (const [name, target] of Object.entries(fileSet.targets)) {
    lines.push(`${name}: ${target.files.length} files (expected ${EXPECTED_COUNTS[name]})`);
    for (const file of target.files) lines.push(`  ${name}/${file.rel}`);
    const contextFiles = target.contextFiles || [];
    lines.push(`${name}: ${contextFiles.length} interface-context bundle files (expected ${EXPECTED_CONTEXT_COUNTS[name]}; not swept)`);
    for (const file of contextFiles) lines.push(`  context ${name}/${file.rel}`);
  }
  lines.push(`total: ${fileSet.total} files (expected ${EXPECTED_TOTAL})`);
  return lines.join('\n') + '\n';
}

function parseArgs(argv) {
  const args = { out: null, fetchedRoot: null, detector: null, listFiles: false, help: false, interfaceContext: true };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') {
      args.help = true;
    } else if (arg === '--no-interface-context') {
      args.interfaceContext = false;
    } else if (arg === '--list-files') {
      args.listFiles = true;
    } else if (arg === '--out' || arg === '--fetched-root' || arg === '--detector') {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('--')) {
        throw new Error(`MEASURE_FP_USAGE: flag ${arg} needs a value.`);
      }
      if (arg === '--out') args.out = value;
      else if (arg === '--fetched-root') args.fetchedRoot = value;
      else args.detector = value;
      index += 1;
    } else if (arg.startsWith('--out=')) {
      args.out = arg.slice('--out='.length);
    } else if (arg.startsWith('--fetched-root=')) {
      args.fetchedRoot = arg.slice('--fetched-root='.length);
    } else if (arg.startsWith('--detector=')) {
      args.detector = arg.slice('--detector='.length);
    } else {
      throw new Error(`MEASURE_FP_USAGE: unknown argument ${JSON.stringify(arg)}.`);
    }
  }
  return args;
}

function usage() {
  return (
    'usage:\n'
    + '  node scripts/measure-fp.cjs --out <path> [--fetched-root <dir>]\n'
    + '  node scripts/measure-fp.cjs --list-files [--fetched-root <dir>]\n'
    + '  node scripts/measure-fp.cjs --out <path> --detector <name>\n'
    + '  node scripts/measure-fp.cjs --out <path> --no-interface-context\n'
    + '  node scripts/measure-fp.cjs --help\n'
    + '\n'
    + 'Runs every registered detector over the 118-file r153 clean-code set\n'
    + 'and writes raw JSON to --out (or to stdout with no --out). The text\n'
    + 'table goes to stdout with --out, to stderr without it. Exit 0 when\n'
    + 'the sweep runs; exit 1 when the harness itself fails (file set not\n'
    + '118, a file missing, an unknown detector, output unwritable);\n'
    + 'exit 2 on bad usage. Reported findings are UNJUDGED — only a manual\n'
    + 'verdict turns one into a false positive.\n'
  );
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error.message}\n${usage()}`);
    process.exitCode = 2;
    return;
  }
  if (args.help) {
    process.stdout.write(usage());
    return;
  }
  const fetchedRoot = args.fetchedRoot !== null
    ? path.resolve(args.fetchedRoot)
    : DEFAULT_FETCHED_ROOT;
  let fileSet;
  try {
    fileSet = reconstructFileSet(fetchedRoot, { interfaceContext: args.interfaceContext });
    fileSet.fetchedRoot = fetchedRoot;
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
    return;
  }
  if (args.listFiles) {
    process.stdout.write(renderFileList(fileSet));
    return;
  }
  let detectorNames;
  try {
    detectorNames = discoverDetectors();
    if (args.detector !== null) {
      if (!detectorNames.includes(args.detector)) {
        throw new Error(`MEASURE_FP_UNKNOWN_DETECTOR: detector ${JSON.stringify(args.detector)} is not registered.`);
      }
      detectorNames = [args.detector];
    }
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
    return;
  }
  let detectors;
  try {
    detectors = resolveDetectors(detectorNames);
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
    return;
  }
  let result;
  try {
    result = measureFp(fileSet, detectors);
  } catch (error) {
    process.stderr.write(`MEASURE_FP_HARNESS: sweep failed: ${error.message}\n`);
    process.exitCode = 1;
    return;
  }
  const json = `${JSON.stringify(result, null, 2)}\n`;
  if (args.out !== null) {
    try {
      fs.writeFileSync(args.out, json, 'utf8');
    } catch (error) {
      process.stderr.write(`MEASURE_FP_HARNESS: cannot write output file ${args.out}: ${error.message}\n`);
      process.exitCode = 1;
      return;
    }
    process.stdout.write(renderTable(result));
  } else {
    process.stdout.write(json);
    process.stderr.write(renderTable(result));
  }
}

if (require.main === module) main();

module.exports = {
  reconstructFileSet,
  collectInterfaceContextFiles,
  discoverDetectors,
  measureFp,
  EXPECTED_TOTAL,
  EXPECTED_COUNTS,
  EXPECTED_CONTEXT_COUNTS,
  INDEX_CONSUMING_DETECTORS,
};
