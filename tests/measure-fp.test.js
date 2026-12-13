// Round 201 — FP-sweep harness tests: the interface-context
// bundle definition. The bundle for index-consuming detectors
// is the swept set plus interfaces/*.sol context files
// (not swept); --no-interface-context reproduces the legacy
// round 190-200 bundle. A synthetic fetched tree with the
// pinned per-target counts exercises reconstruction without
// the real fetched trees.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  reconstructFileSet,
  collectInterfaceContextFiles,
  measureFp,
  EXPECTED_TOTAL,
  EXPECTED_COUNTS,
  EXPECTED_CONTEXT_COUNTS,
} = require('../scripts/measure-fp.cjs');

const SOL = 'contract C { uint256 public x; }\n';

function write(root, rel, content = SOL) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content);
}

// Build a synthetic fetched root matching the pinned counts:
// swept merkl 2 / aave 14 / ethena 6 / lido 53 / usual 3 /
// ssv 40; interface context lido 26 / usual 6 / others 0
// (SSV interfaces are inside its swept recursive set).
function buildFetchedRoot() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'measure-fp-r201-'));
  for (let i = 0; i < EXPECTED_COUNTS.merkl; i += 1) write(root, `r127-fetched/M${i}.sol`);
  for (let i = 0; i < EXPECTED_COUNTS.aave; i += 1) write(root, `r131-fetched/A${i}.sol`);
  for (let i = 0; i < EXPECTED_COUNTS.ethena; i += 1) write(root, `r138-fetched/E${i}.sol`);

  const scope = [];
  for (let i = 0; i < EXPECTED_COUNTS.lido; i += 1) {
    const repo = ['lend', 'lend-markets', 'lend-irm'][i % 3];
    const rel = `src/S${i}.sol`;
    scope.push({ repo, path: rel });
    write(root, `r145-fetched/${repo}/${rel}`);
  }
  write(root, 'r145-fetched/scope53.json', JSON.stringify(scope));
  // 26 interface-context files across the three clones repos,
  // incl. a nested interfaces/ dir and a mocks/ decoy that
  // must be excluded.
  for (let i = 0; i < 7; i += 1) write(root, `r145-clones/lend/src/interfaces/IL${i}.sol`);
  for (let i = 0; i < 11; i += 1) write(root, `r145-clones/lend-markets/src/interfaces/IM${i}.sol`);
  for (let i = 0; i < 8; i += 1) write(root, `r145-clones/lend-irm/src/sub/interfaces/IR${i}.sol`);
  write(root, 'r145-clones/lend/src/mocks/interfaces/IMock.sol');

  write(root, 'r140-fetched/usual-m/src/usual/UsualM.sol');
  write(root, 'r140-fetched/usual-m/src/usual/UsualMV2.sol');
  write(root, 'r140-fetched/usual-m/src/oracle/NAVProxyMPriceFeed.sol');
  for (let i = 0; i < 6; i += 1) write(root, `r140-fetched/usual-m/src/usual/interfaces/IU${i}.sol`);

  for (let i = 0; i < 11; i += 1) write(root, `r142-fetched/ssv/contracts/interfaces/IS${i}.sol`);
  for (let i = 0; i < EXPECTED_COUNTS.ssv - 11; i += 1) write(root, `r142-fetched/ssv/contracts/C${i}.sol`);
  return root;
}

test('measure-fp: reconstruction carries pinned interface-context counts (round 201)', () => {
  const root = buildFetchedRoot();
  const fileSet = reconstructFileSet(root);
  assert.equal(fileSet.total, EXPECTED_TOTAL);
  assert.equal(fileSet.interfaceContext, true);
  for (const [name, target] of Object.entries(fileSet.targets)) {
    assert.equal(target.files.length, EXPECTED_COUNTS[name], name);
    assert.equal(target.contextFiles.length, EXPECTED_CONTEXT_COUNTS[name], name);
  }
  const lidoRels = fileSet.targets.lido.contextFiles.map((f) => f.rel);
  assert.ok(lidoRels.includes('lend/src/interfaces/IL0.sol'));
  assert.ok(lidoRels.includes('lend-irm/src/sub/interfaces/IR0.sol'));
  assert.ok(!lidoRels.some((rel) => rel.includes('mocks')), 'mocks excluded');
  const usualRels = fileSet.targets.usual.contextFiles.map((f) => f.rel);
  assert.ok(usualRels.includes('src/usual/interfaces/IU0.sol'));
});

test('measure-fp: legacy mode carries no interface context (round 201)', () => {
  const root = buildFetchedRoot();
  const fileSet = reconstructFileSet(root, { interfaceContext: false });
  assert.equal(fileSet.interfaceContext, false);
  assert.equal(fileSet.total, EXPECTED_TOTAL);
  for (const target of Object.values(fileSet.targets)) {
    assert.deepEqual(target.contextFiles, []);
  }
});

test('measure-fp: a changed interface tree fails loudly (round 201)', () => {
  const root = buildFetchedRoot();
  write(root, 'r145-clones/lend/src/interfaces/IExtra.sol');
  assert.throws(() => reconstructFileSet(root), /interface-context files, expected 26/);
});

test('measure-fp: a missing clones tree fails loudly, legacy still runs (round 201)', () => {
  const root = buildFetchedRoot();
  fs.rmSync(path.join(root, 'r145-clones'), { recursive: true, force: true });
  assert.throws(() => reconstructFileSet(root), /interface-context root not found/);
  const legacy = reconstructFileSet(root, { interfaceContext: false });
  assert.equal(legacy.total, EXPECTED_TOTAL);
});

test('measure-fp: context collection dedupes swept files and same-name interfaces (round 201)', () => {
  const root = buildFetchedRoot();
  // SSV interfaces are already swept: dedupe leaves zero.
  const ssvSwept = [];
  for (let i = 0; i < 11; i += 1) ssvSwept.push(`interfaces/IS${i}.sol`);
  assert.deepEqual(collectInterfaceContextFiles(root, 'ssv', ssvSwept), []);
  // Same interface basename in two Lido repos: distinct
  // relpaths, both collected (resolution, not collection,
  // decides relevance).
  write(root, 'r145-clones/lend-markets/src/interfaces/IL0.sol');
  const lido = collectInterfaceContextFiles(root, 'lido', []);
  const rels = lido.map((f) => f.rel);
  assert.ok(rels.includes('lend/src/interfaces/IL0.sol'));
  assert.ok(rels.includes('lend-markets/src/interfaces/IL0.sol'));
});

test('measure-fp: bundle carries context to bundled detectors only, context not swept (round 201)', () => {
  const root = buildFetchedRoot();
  const fileSet = reconstructFileSet(root);
  fileSet.fetchedRoot = root;
  const seen = { bundled: [], plain: [] };
  const fake = (bucket) => (record) => {
    bucket.push(record);
    return { findings: [], skipped: 0, errors: [] };
  };
  const detectors = new Map([
    ['solidity-access-control', fake(seen.bundled)],
    ['secret-scan', fake(seen.plain)],
  ]);
  const result = measureFp(fileSet, detectors);
  // Invocations count swept files only: 118 x 2 detectors.
  assert.equal(result.totals.invocations, EXPECTED_TOTAL * 2);
  assert.equal(seen.bundled.length, EXPECTED_TOTAL);
  assert.equal(seen.plain.length, EXPECTED_TOTAL);
  assert.ok(seen.plain.every((record) => record.files === undefined));
  const lidoRecord = seen.bundled.find((record) => record.filename.startsWith('lido/'));
  assert.equal(lidoRecord.files.length, EXPECTED_COUNTS.lido + EXPECTED_CONTEXT_COUNTS.lido);
  assert.ok(lidoRecord.files.some((f) => f.filename === 'lido/lend/src/interfaces/IL0.sol'));
  const usualRecord = seen.bundled.find((record) => record.filename.startsWith('usual/'));
  assert.equal(usualRecord.files.length, EXPECTED_COUNTS.usual + EXPECTED_CONTEXT_COUNTS.usual);
  assert.equal(result.record_bundling.interface_context, true);
  assert.match(result.record_bundling.definition, /round-201/);
  assert.equal(result.targets.lido.context_count, EXPECTED_CONTEXT_COUNTS.lido);
});
