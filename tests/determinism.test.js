// Determinism and shared-parse equivalence (Phase 5, round 120).
//
// Round 120 added the shared-parse multi-detector `all-js` (one
// parse per record, all 13 JavaScript detectors over the same AST)
// and rewrote the Acorn adapter to build fresh objects instead of
// mutating Acorn's nodes. These tests pin what the round promises:
//   - `all-js` returns EXACTLY the concatenation of the 13
//     single-detector runs, in the canonical config order, on the
//     same records (same findings, same order — byte-identical
//     JSON, not just the same set).
//   - Two `all-js` runs over the same records are byte-identical.
//   - A report rendered twice from the same findings with a fixed
//     generatedAt is byte-identical (JSON and markdown).
//   - A record that fails validation or parsing is skipped ONCE by
//     `all-js` (not once per detector); a record on which ONE
//     config throws is still scanned by the other configs.
// The last case used to rely on the pre-existing tainted-redos
// crash (`const { sink } = raw;` — bindPattern read
// `config.sinkRoots` without a guard and redos defines none; see
// docs/performance-v1.md): redos was the only JavaScript config
// without sinkRoots, so it crashed while the other twelve scanned
// the same record normally. Round 122 fixed the crash with the
// `|| {}` guard, so the record is now fully scanned (pinned
// below); the isolation property is now pinned with a synthetic
// throwing config instead, and the crash shape is pinned in the
// equivalence records.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { getDetector, runDetector } = require('../src/detection/detector');
const { ALL_JS_DETECTOR_NAMES, createMultiTaintDetector } = require('../src/detection/all-js');
const { CONFIG: traversalConfig } = require('../src/detection/tainted-path-traversal');
const { generateReport } = require('../src/report/generator');

const IDS = { session_id: 's1', target_id: 't1', asset_id: 'a1' };

// Records that exercise several detectors at once: a tainted
// path traversal, a tainted command execution, a tainted SQL
// query, a tainted ReDoS pattern, and a tainted prototype
// pollution — plus a clean record (no findings) and a record
// with an aliased sink.
const RECORDS = [
  { content: 'const fs = require("fs"); function f(p) { fs.readFileSync(p); }', language: 'javascript' },
  { content: 'const cp = require("child_process"); function g(cmd) { cp.exec(cmd); }', language: 'javascript' },
  { content: 'const db = require("pg"); function h(q) { db.query(q); }', language: 'javascript' },
  { content: 'function k(p) { new RegExp(p); }', language: 'javascript' },
  { content: 'const _ = require("lodash"); function m(o, v) { _.set(o, "a.b", v); }', language: 'javascript' },
  { content: 'const x = 1 + 2;', language: 'javascript' },
  { content: 'const fs = require("fs"); const read = fs.readFileSync; function n(p) { read(p); }', language: 'javascript' },
  // Round 122: the shape that used to crash tainted-redos (bare-name
  // destructuring root, no sinkRoots in the redos config). Redos now
  // scans it (0 findings); path-traversal still flags its sink.
  { content: 'const fs = require("fs"); const { sink } = raw; function f(p) { fs.readFileSync(p); }', language: 'javascript' },
];

function runSingles(records) {
  const findings = [];
  let skipped = 0;
  for (const name of ALL_JS_DETECTOR_NAMES) {
    const { detector } = getDetector(name);
    const result = detector({ tool: 'determinism-test', results: records }, IDS);
    findings.push(...result.findings);
    skipped += result.skipped;
  }
  return { findings, skipped };
}

test('all-js lists the 13 JavaScript detectors in the canonical order', () => {
  assert.deepEqual(ALL_JS_DETECTOR_NAMES, [
    'tainted-deserialize',
    'tainted-command-execution',
    'tainted-sql',
    'tainted-xss',
    'tainted-ssti',
    'tainted-path-traversal',
    'tainted-ssrf',
    'tainted-ldap',
    'tainted-xpath',
    'tainted-open-redirect',
    'tainted-xxe',
    'tainted-redos',
    'tainted-prototype-pollution',
  ]);
  const resolved = getDetector('all-js');
  assert.equal(resolved.source, 'all-js');
  assert.equal(typeof resolved.detector, 'function');
});

test('all-js output equals the concatenation of the 13 single-detector runs', () => {
  const input = { tool: 'determinism-test', results: RECORDS };
  const { detector } = getDetector('all-js');
  const multi = runDetector(detector, input, IDS);
  assert.equal(multi.error, undefined);
  const singles = runSingles(RECORDS);
  assert.equal(multi.findings.length, singles.findings.length);
  assert.equal(JSON.stringify(multi.findings), JSON.stringify(singles.findings));
  assert.equal(multi.skipped, 0);
  assert.equal(singles.skipped, 0);
});

test('two all-js runs over the same records are byte-identical', () => {
  const input = { tool: 'determinism-test', results: RECORDS };
  const { detector } = getDetector('all-js');
  const first = runDetector(detector, input, IDS);
  const second = runDetector(detector, input, IDS);
  assert.equal(JSON.stringify(first), JSON.stringify(second));
});

test('a report rendered twice from all-js findings with a fixed generatedAt is byte-identical', () => {
  const input = { tool: 'determinism-test', results: RECORDS };
  const { detector } = getDetector('all-js');
  const { findings } = runDetector(detector, input, IDS);
  assert.ok(findings.length > 0);
  const options = { programName: 'determinism-test', generatedAt: '2026-11-29T00:00:00.000Z' };
  assert.equal(
    generateReport(findings, { ...options, format: 'json' }),
    generateReport(findings, { ...options, format: 'json' }),
  );
  assert.equal(
    generateReport(findings, { ...options, format: 'markdown' }),
    generateReport(findings, { ...options, format: 'markdown' }),
  );
});

test('all-js skips a record that fails validation or parsing exactly once', () => {
  const { detector } = getDetector('all-js');
  const empty = runDetector(detector, { content: '', language: 'javascript' }, IDS);
  assert.equal(empty.findings.length, 0);
  assert.equal(empty.skipped, 1);
  assert.equal(empty.errors.length, 1);
  assert.match(empty.errors[0], /^all-js: record has no non-empty string/);
  const unparsable = runDetector(detector, { content: 'function (', language: 'javascript' }, IDS);
  assert.equal(unparsable.findings.length, 0);
  assert.equal(unparsable.skipped, 1);
  assert.equal(unparsable.errors.length, 1);
  assert.match(unparsable.errors[0], /^all-js: failed to parse content as JavaScript/);
});

test('all-js fully scans a record that used to crash tainted-redos (round 122)', () => {
  // `const { sink } = raw;` crashed tainted-redos before round 122
  // (bindPattern read config.sinkRoots without a guard and redos
  // defines none) while the other twelve configs scanned normally.
  // The `|| {}` guard fixed it: the record is now fully scanned,
  // no config skips it, no error is recorded.
  const { detector } = getDetector('all-js');
  const code = 'const fs = require("fs"); const { sink } = raw; function f(p) { fs.readFileSync(p); }';
  const result = runDetector(detector, { content: code, language: 'javascript' }, IDS);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].vulnerability_type, 'path traversal');
  assert.equal(result.skipped, 0);
  assert.deepEqual(result.errors, []);
  // The single-detector runs agree: redos scans it cleanly now.
  const redos = getDetector('tainted-redos').detector({ content: code, language: 'javascript' }, IDS);
  assert.equal(redos.skipped, 0);
  assert.deepEqual(redos.errors, []);
  assert.equal(redos.findings.length, 0);
  const traversal = getDetector('tainted-path-traversal').detector({ content: code, language: 'javascript' }, IDS);
  assert.equal(traversal.findings.length, 1);
});

test('all-js still reports the other detectors when one config throws on a record', () => {
  // The per-config isolation property, now pinned with a synthetic
  // throwing config (the real redos crash that used to exercise it
  // was fixed in round 122). The throwing config is a Proxy that
  // throws on any config property read except detectorName, so the
  // failure happens inside the per-config try in all-js no matter
  // which engine site reads the config first.
  const throwingConfig = new Proxy({ detectorName: 'throwing-test' }, {
    get(target, prop) {
      if (prop === 'detectorName') return target.detectorName;
      throw new Error('synthetic config failure');
    },
  });
  const detector = createMultiTaintDetector([traversalConfig, throwingConfig], 'all-js-test');
  const code = 'const fs = require("fs"); function f(p) { fs.readFileSync(p); }';
  const result = runDetector(detector, { content: code, language: 'javascript' }, IDS);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].vulnerability_type, 'path traversal');
  assert.equal(result.skipped, 1);
  assert.deepEqual(result.errors, ['synthetic config failure']);
});
