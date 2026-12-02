// Conservative semantic dedup (round 48): a second dedup pass after the
// exact-key dedup, over that pass's representatives. Two findings merge
// ONLY when all four hold: same normalized vulnerability_type, same
// asset_id, same CVSS base vector AND same severity (or, when neither
// carries a vector, the same severity band), and at least one shared
// evidence entry. Anything looser — fuzzy text similarity, same type +
// asset without shared evidence — is out of scope by design.
//
// Fixtures only; no scanner, no network, no live target.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const {
  validateFinding,
  dedupeFindings,
  semanticDedupeFindings,
  semanticallyDuplicates,
} = require('../src/analysis/validator');
const { generateReport } = require('../src/report/generator');

function loadFixture(name) {
  return JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', `${name}.json`), 'utf8'));
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

// A pair that SHOULD merge: same type (case differs), same asset, same
// vector, same severity, and one shared evidence entry — but different
// first reproduction steps, so the exact-key dedup does NOT merge them.
function mergeablePair() {
  const sharedEntry = loadFixture('confirmed-full').evidence[0];
  const first = clone(loadFixture('confirmed-full'));
  first.finding_id = 'F-SEM-A';
  const second = clone(loadFixture('confirmed-full'));
  second.finding_id = 'F-SEM-B';
  second.vulnerability_type = 'stored cross-site scripting';
  second.steps_to_reproduce = [
    'Post a comment with an <img onerror> payload on https://lab.local/comments',
    'Reload the comments page as another lab user',
  ];
  second.evidence = [
    sharedEntry,
    { request: 'GET https://lab.local/comments', response: '200 OK, stored <img> tag rendered', notes: 'Second lab run' },
  ];
  second.references = ['https://example.test/lab/stored-xss', 'https://example.test/lab/stored-xss-2'];
  return [first, second];
}

test('semantic dedup merges the pair: union evidence, highest score, merged_from', () => {
  const [first, second] = mergeablePair();
  assert.equal(semanticallyDuplicates(first, second), true);
  const result = semanticDedupeFindings([first, second]);
  assert.equal(result.groups.length, 1);
  assert.equal(result.duplicates, 1);
  const group = result.groups[0];
  assert.deepEqual(group.findings.map((finding) => finding.finding_id), ['F-SEM-A', 'F-SEM-B']);
  const merged = group.merged;
  assert.equal(merged.finding_id, 'F-SEM-A');
  assert.deepEqual(merged.merged_from, ['F-SEM-A', 'F-SEM-B']);
  // Evidence union: the shared entry once, plus the second run's entry.
  assert.equal(merged.evidence.length, 2);
  assert.equal(merged.evidence[0].request, 'POST https://lab.local/comments');
  assert.equal(merged.evidence[1].request, 'GET https://lab.local/comments');
  // Steps union: both step lists, exact-string dedup (the shared
  // 'Reload the comments page as another lab user' step appears once).
  assert.equal(merged.steps_to_reproduce.length, 4);
  assert.deepEqual(merged.references, ['https://example.test/lab/stored-xss', 'https://example.test/lab/stored-xss-2']);
  // Same vector, so the merged score is the vector-computed score.
  assert.equal(merged.cvss_score, 7.5);
  assert.equal(merged.cvss_vector, first.cvss_vector);
  // The merged finding still validates as valid.
  assert.equal(validateFinding(merged).verdict, 'valid');
});

test('semantic dedup does NOT merge when the base vector differs', () => {
  const [first, second] = mergeablePair();
  // Same severity band (high) and shared evidence, but a different
  // base vector: PR:L + C:H/I:H/A:H computes to 8.8, still high.
  second.cvss_vector = 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H';
  second.cvss_score = 8.8;
  assert.equal(semanticallyDuplicates(first, second), false);
  const result = semanticDedupeFindings([first, second]);
  assert.equal(result.groups.length, 2);
  assert.equal(result.duplicates, 0);
  assert.equal(result.groups[0].merged.finding_id, 'F-SEM-A');
  assert.equal(result.groups[0].merged.merged_from, undefined);
});

test('semantic dedup does NOT merge when the asset differs', () => {
  const [first, second] = mergeablePair();
  second.asset_id = 'lab-asset-02';
  assert.equal(semanticallyDuplicates(first, second), false);
  assert.equal(semanticDedupeFindings([first, second]).groups.length, 2);
});

test('semantic dedup does NOT merge when no evidence entry is shared', () => {
  const [first, second] = mergeablePair();
  second.evidence = [
    { request: 'GET https://lab.local/other', response: '200 OK', notes: 'Unrelated lab run' },
  ];
  assert.equal(semanticallyDuplicates(first, second), false);
  assert.equal(semanticDedupeFindings([first, second]).groups.length, 2);
});

test('semantic dedup does NOT merge when the vulnerability type differs', () => {
  const [first, second] = mergeablePair();
  second.vulnerability_type = 'SQL Injection';
  assert.equal(semanticallyDuplicates(first, second), false);
  assert.equal(semanticDedupeFindings([first, second]).groups.length, 2);
});

test('semantic dedup does NOT merge when the severity differs', () => {
  const [first, second] = mergeablePair();
  second.severity = 'medium';
  assert.equal(semanticallyDuplicates(first, second), false);
  assert.equal(semanticDedupeFindings([first, second]).groups.length, 2);
});

test('semantic dedup merges the no-vector pair on shared severity band, score is the max declared', () => {
  const [first, second] = mergeablePair();
  delete first.cvss_vector;
  delete second.cvss_vector;
  first.cvss_score = 7.5;
  second.cvss_score = 8.8;
  assert.equal(semanticallyDuplicates(first, second), true);
  const result = semanticDedupeFindings([first, second]);
  assert.equal(result.groups.length, 1);
  assert.equal(result.groups[0].merged.cvss_score, 8.8);
  assert.equal(result.groups[0].merged.cvss_vector, undefined);
  assert.equal(validateFinding(result.groups[0].merged).verdict, 'valid');
});

test('semantic dedup does NOT merge a vector finding with a vector-less one', () => {
  const [first, second] = mergeablePair();
  delete second.cvss_vector;
  second.cvss_score = 7.5;
  assert.equal(semanticallyDuplicates(first, second), false);
  assert.equal(semanticDedupeFindings([first, second]).groups.length, 2);
});

test('semantic dedup does NOT merge when one vector is malformed', () => {
  const [first, second] = mergeablePair();
  second.cvss_vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N';
  assert.equal(semanticallyDuplicates(first, second), false);
  assert.equal(semanticDedupeFindings([first, second]).groups.length, 2);
});

test('semantic dedup does NOT merge on an empty evidence entry alone', () => {
  const [first, second] = mergeablePair();
  first.evidence = [{}];
  second.evidence = [{}];
  assert.equal(semanticallyDuplicates(first, second), false);
  assert.equal(semanticDedupeFindings([first, second]).groups.length, 2);
});

test('semantic dedup handles non-array and empty input like the exact dedup', () => {
  assert.deepEqual(semanticDedupeFindings([]), { groups: [], duplicates: 0 });
  assert.deepEqual(semanticDedupeFindings(null), { groups: [], duplicates: 0 });
  assert.deepEqual(semanticDedupeFindings(undefined), { groups: [], duplicates: 0 });
});

test('semantic dedup is greedy on the representative, not transitive-closure', () => {
  const [first, second] = mergeablePair();
  // A third finding matches the SECOND member's steps/evidence profile
  // but not the representative's: it shares evidence with the second
  // only through an entry the representative does not carry.
  const third = clone(second);
  third.finding_id = 'F-SEM-C';
  third.evidence = [
    { request: 'GET https://lab.local/comments', response: '200 OK, stored <img> tag rendered', notes: 'Second lab run' },
    { request: 'POST https://lab.local/comments/2', response: '200 OK', notes: 'Third lab run' },
  ];
  third.steps_to_reproduce = ['A completely different first step'];
  // third shares the second run's evidence entry with second, but the
  // representative (first) carries only the shared POST entry — which
  // third does NOT carry. So third does not match the representative.
  assert.equal(semanticallyDuplicates(first, third), false);
  assert.equal(semanticallyDuplicates(second, third), true);
  const result = semanticDedupeFindings([first, second, third]);
  assert.equal(result.groups.length, 2);
  assert.equal(result.duplicates, 1);
  assert.deepEqual(result.groups[0].findings.map((finding) => finding.finding_id), ['F-SEM-A', 'F-SEM-B']);
  assert.deepEqual(result.groups[1].findings.map((finding) => finding.finding_id), ['F-SEM-C']);
});

test('generator renders merged_from in Markdown, JSON, and HTML', () => {
  const [first, second] = mergeablePair();
  const merged = semanticDedupeFindings([first, second]).groups[0].merged;
  const options = { programName: 'Lab Program', generatedAt: '2026-11-26T05:55:00+07:00' };
  const markdown = generateReport([merged], options);
  assert.match(markdown, /- \*\*Merged from:\*\* F-SEM-A, F-SEM-B/);
  const json = JSON.parse(generateReport([merged], { ...options, format: 'json' }));
  assert.deepEqual(json.findings[0].merged_from, ['F-SEM-A', 'F-SEM-B']);
  assert.deepEqual(json.groups[0].findings[0].merged_from, ['F-SEM-A', 'F-SEM-B']);
  const html = generateReport([merged], { ...options, format: 'html' });
  assert.match(html, /<dt>Merged from<\/dt><dd>F-SEM-A, F-SEM-B<\/dd>/);
  // A singleton renders no merged-from line anywhere.
  const plain = generateReport([first], options);
  assert.doesNotMatch(plain, /Merged from/);
  assert.doesNotMatch(generateReport([first], { ...options, format: 'html' }), /Merged from/);
  assert.equal(JSON.parse(generateReport([first], { ...options, format: 'json' })).findings[0].merged_from, undefined);
});

test('exact dedup still runs first and is unchanged by the semantic pass', () => {
  const dupA = loadFixture('duplicate-a');
  const dupB = loadFixture('duplicate-b');
  const other = loadFixture('confirmed-full');
  const exact = dedupeFindings([dupA, dupB, other]);
  assert.equal(exact.groups.length, 2);
  assert.equal(exact.duplicates, 1);
  const representatives = exact.groups.map((group) => group.findings[0]);
  const semantic = semanticDedupeFindings(representatives);
  assert.equal(semantic.groups.length, 2);
  assert.equal(semantic.duplicates, 0);
  assert.deepEqual(
    semantic.groups.map((group) => group.merged.finding_id),
    ['F-R31-DUP-A', 'F-R31-CONFIRMED-FULL'],
  );
});

test('non-object and meaningless evidence entries never count as shared (round 118, F7 tail)', () => {
  // Round 118: the canonicalEvidenceEntry non-object branch and the
  // hasNonEmptyStringLeaf primitive branch had no test — a stray
  // number in the evidence array must never merge two findings, and
  // an entry whose only content is a number must not count as
  // meaningful evidence either.
  const [first, second] = mergeablePair();
  const numericEvidence = clone(second);
  numericEvidence.evidence = [42, 'a stray string'];
  assert.equal(semanticallyDuplicates(first, numericEvidence), false);

  const bothNumeric = clone(first);
  bothNumeric.finding_id = 'F-SEM-C';
  bothNumeric.evidence = [42];
  const otherNumeric = clone(second);
  otherNumeric.finding_id = 'F-SEM-D';
  otherNumeric.evidence = [42];
  assert.equal(semanticallyDuplicates(bothNumeric, otherNumeric), false);

  const numericLeafOnly = clone(second);
  numericLeafOnly.evidence = [{ request: '', response: '', notes: '', trace_id: 7 }];
  assert.equal(semanticallyDuplicates(first, numericLeafOnly), false);

  // The same shape with a real string leaf IS meaningful and merges.
  const stringLeaf = clone(second);
  stringLeaf.evidence = [{ request: '', response: '', notes: '', trace_id: 'trace-7' }];
  const firstWithSameLeaf = clone(first);
  firstWithSameLeaf.evidence = [{ request: '', response: '', notes: '', trace_id: 'trace-7' }];
  assert.equal(semanticallyDuplicates(firstWithSameLeaf, stringLeaf), true);
});

test('validateFinding with a non-object options value returns the rule verdict only (validator.js:320)', () => {
  // The options argument is `options.verifier`; a null or
  // non-object options value means "no verifier configured", so the
  // rule result is returned unchanged, exactly like the no-options call.
  const finding = clone(loadFixture('confirmed-full'));
  assert.deepEqual(validateFinding(finding, null), validateFinding(finding));
  assert.deepEqual(validateFinding(finding, 'stub'), validateFinding(finding));
  assert.deepEqual(validateFinding(finding, 42), validateFinding(finding));
});

test('rootCauseKey uses (no-steps) for an empty first step (validator.js:353)', () => {
  const { rootCauseKey } = require('../src/analysis/validator');
  assert.equal(
    rootCauseKey({ vulnerability_type: 'Cross-Site Scripting', asset_id: 'lab-asset-01', steps_to_reproduce: [''] }),
    'cross-site scripting|lab-asset-01|(no-steps)',
  );
  assert.equal(
    rootCauseKey({ vulnerability_type: 'Cross-Site Scripting', asset_id: 'lab-asset-01', steps_to_reproduce: ['   '] }),
    'cross-site scripting|lab-asset-01|(no-steps)',
  );
});

test('semanticallyDuplicates refuses non-objects and missing type/asset before any other rule (validator.js:515, 518-519, 421)', () => {
  // The guard: a non-object argument never merges (validator.js:515).
  assert.equal(semanticallyDuplicates(null, {}), false);
  assert.equal(semanticallyDuplicates('not-an-object', {}), false);
  assert.equal(semanticallyDuplicates({}, null), false);
  // A missing vulnerability_type normalizes to '' and never matches
  // (validator.js:421).
  const typed = { vulnerability_type: 'x', asset_id: 'a', severity: 'high' };
  assert.equal(semanticallyDuplicates({}, typed), false);
  assert.equal(semanticallyDuplicates(typed, {}), false);
  // A missing asset_id normalizes to '' and never matches
  // (validator.js:518-519).
  const noAssetA = { vulnerability_type: 'x', severity: 'high' };
  const withAsset = { vulnerability_type: 'x', asset_id: 'a', severity: 'high' };
  assert.equal(semanticallyDuplicates(noAssetA, withAsset), false);
  assert.equal(semanticallyDuplicates(withAsset, noAssetA), false);
});

test('semantic dedup keys a null member as empty type, asset, and band (validator.js:420, 535, 540)', () => {
  // semanticKeyFor is only reached through semanticDedupeFindings;
  // a null member becomes its own group with the all-empty key, and
  // a later finding never merges into it (the null representative
  // fails the guard in semanticallyDuplicates).
  const result = semanticDedupeFindings([null]);
  assert.deepEqual(result, { groups: [{ key: '||band:', findings: [null], merged: null }], duplicates: 0 });
  const [first] = mergeablePair();
  assert.equal(semanticDedupeFindings([null, first]).groups.length, 2);
});

test('AST-style evidence with array values is meaningful and merges (validator.js:468, 475)', () => {
  // Round-96 fallback entries (no request/response/notes) carrying
  // an array value: stableStringify takes the array branch and
  // hasNonEmptyStringLeaf takes the array branch, so two findings
  // sharing the entry merge.
  const entry = { type: 'sink', tags: ['a', 'b'] };
  const first = { vulnerability_type: 'SQL Injection', asset_id: 'a', severity: 'high', evidence: [entry] };
  const second = { vulnerability_type: 'SQL Injection', asset_id: 'a', severity: 'high', evidence: [{ type: 'sink', tags: ['a', 'b'] }] };
  assert.equal(semanticallyDuplicates(first, second), true);
  const nested = { vulnerability_type: 'SQL Injection', asset_id: 'a', severity: 'high', evidence: [{ type: 'sink', matrix: [['x']] }] };
  const nestedTwin = { vulnerability_type: 'SQL Injection', asset_id: 'a', severity: 'high', evidence: [{ type: 'sink', matrix: [['x']] }] };
  assert.equal(semanticallyDuplicates(nested, nestedTwin), true);
});

test('a finding without an evidence array can never be the shared-evidence side (validator.js:495)', () => {
  const [first] = mergeablePair();
  const noEvidence = clone(first);
  delete noEvidence.evidence;
  assert.equal(semanticallyDuplicates(noEvidence, first), false);
  assert.equal(semanticallyDuplicates(first, noEvidence), false);
  const nonArray = clone(first);
  nonArray.evidence = 'not-an-array';
  assert.equal(semanticallyDuplicates(nonArray, first), false);
});

test('merge keeps non-array steps, non-string steps and references, and the max temporal/environmental scores (validator.js:583-587, 601, 606)', () => {
  // All three members merge (same type/asset/severity, shared
  // request entry, no vectors): the member with a non-array steps
  // value contributes nothing, a non-string step is keyed by its
  // JSON form but kept as-is, a missing references list contributes
  // nothing, a non-string reference is keyed by its JSON form but
  // kept as-is, and the temporal/environmental scores are the max
  // of the declared values present.
  const shared = { request: 'POST https://lab.local/comments' };
  const first = {
    finding_id: 'F-MRG-A',
    vulnerability_type: 'SQL Injection',
    asset_id: 'a',
    severity: 'high',
    cvss_temporal_score: 5.0,
    cvss_environmental_score: 4.0,
    evidence: [shared],
    steps_to_reproduce: ['s1'],
    references: ['https://example.test/1'],
  };
  const second = {
    finding_id: 'F-MRG-B',
    vulnerability_type: 'SQL Injection',
    asset_id: 'a',
    severity: 'high',
    cvss_temporal_score: 6.0,
    evidence: [shared],
    steps_to_reproduce: [42],
    references: [{ url: 'https://example.test/2' }],
  };
  const third = {
    finding_id: 'F-MRG-C',
    vulnerability_type: 'SQL Injection',
    asset_id: 'a',
    severity: 'high',
    evidence: [shared],
    steps_to_reproduce: 'not-an-array',
  };
  const result = semanticDedupeFindings([first, second, third]);
  assert.equal(result.groups.length, 1);
  assert.equal(result.duplicates, 2);
  const merged = result.groups[0].merged;
  assert.deepEqual(merged.steps_to_reproduce, ['s1', 42]);
  assert.deepEqual(merged.references, ['https://example.test/1', { url: 'https://example.test/2' }]);
  assert.equal(merged.cvss_temporal_score, 6.0);
  assert.equal(merged.cvss_environmental_score, 4.0);
  assert.deepEqual(merged.merged_from, ['F-MRG-A', 'F-MRG-B', 'F-MRG-C']);
});

test('AST evidence with an undefined array item still canonicalizes and merges (validator.js:468, 475)', () => {
  // The round-96 fallback entry whose only string leaf sits inside
  // an array: hasNonEmptyStringLeaf must take the array branch
  // (L475) — the earlier AST test never reached it because .some()
  // short-circuited on the non-empty 'type' string first — and
  // stableStringify must map the undefined item to 'null' (L468).
  // The entry is built in JS, not JSON, so the undefined survives.
  const entry = { type: '', tags: [undefined, 'a'] };
  const first = { vulnerability_type: 'SQL Injection', asset_id: 'a', severity: 'high', evidence: [entry] };
  const second = { vulnerability_type: 'SQL Injection', asset_id: 'a', severity: 'high', evidence: [{ type: '', tags: [undefined, 'a'] }] };
  assert.equal(semanticallyDuplicates(first, second), true);
  assert.equal(semanticDedupeFindings([first, second]).duplicates, 1);
});
