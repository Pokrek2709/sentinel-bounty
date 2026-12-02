// F7 tail re-audit, round 141: pins for the branch gaps the round-118
// audit left as line-covered but branch-untaken (single-process V8
// block coverage over the F7 test set). Each test names the module,
// the line, and the branch it pins. Fixtures only; no scanner, no
// network, no live target.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const {
  generateReport,
  groupFindingsByTarget,
} = require('../src/report/generator');
const { renderTemplateReport } = require('../src/report/templates');

function loadFixture(name) {
  return JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', `${name}.json`), 'utf8'));
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

const OPTS = { programName: 'Lab Program', generatedAt: '2026-11-26T02:00:00.000Z' };

// --- generator.js -------------------------------------------------------

test('generator: an invalid declared cvss_temporal_score throws (generator.js:253-255)', () => {
  // Symmetric with the environmental case already pinned in
  // cvss-temporal-environmental.test.js: the generator refuses a
  // present-but-invalid temporal score instead of rendering it.
  const finding = clone(loadFixture('confirmed-full'));
  finding.cvss_temporal_score = 11;
  assert.throws(
    () => generateReport([finding], OPTS),
    /has invalid cvss_temporal_score: 11/,
  );
  const stringScore = clone(loadFixture('confirmed-full'));
  stringScore.cvss_temporal_score = 'high';
  assert.throws(
    () => generateReport([stringScore], OPTS),
    /has invalid cvss_temporal_score: high/,
  );
});

test('groupFindingsByTarget refuses a non-array input (generator.js:391-393)', () => {
  assert.throws(() => groupFindingsByTarget(null), /groupFindingsByTarget expects an array of findings/);
  assert.throws(() => groupFindingsByTarget('not-an-array'), /groupFindingsByTarget expects an array of findings/);
  assert.throws(() => groupFindingsByTarget(42), /groupFindingsByTarget expects an array of findings/);
});

test('formatValue renders an empty or non-string cwe_id instead of crashing (generator.js:428-429)', () => {
  // cwe_id is a checklist item, not a schema-required field, so an
  // empty or numeric value reaches formatValue: the empty string
  // falls back to 'Not provided' and a number renders through
  // String(value). Both arms were unpinned before this round.
  const empty = clone(loadFixture('confirmed-full'));
  empty.cwe_id = '';
  const markdown = generateReport([empty], OPTS);
  assert.match(markdown, /- \*\*CWE:\*\* Not provided/);
  const html = generateReport([empty], { ...OPTS, format: 'html' });
  assert.match(html, /<dt>CWE<\/dt><dd>Not provided<\/dd>/);

  const numeric = clone(loadFixture('confirmed-full'));
  numeric.cwe_id = 123;
  assert.match(generateReport([numeric], OPTS), /- \*\*CWE:\*\* 123/);
});

test('formatAiVerdict renders every part of a malformed ai_verdict as unknown (generator.js:463-466)', () => {
  // A finding read from a file can carry a malformed ai_verdict;
  // rendering must never crash on it — each unknown part renders as
  // 'unknown' and an empty reasons list as 'no reasons given'.
  const finding = clone(loadFixture('confirmed-full'));
  finding.ai_verdict = {};
  finding.ai_verdict_source = '';
  const markdown = generateReport([finding], OPTS);
  assert.match(
    markdown,
    /- \*\*AI verdict \(advisory\):\*\* unknown \(confidence unknown, source: unknown\) — no reasons given/,
  );
  const emptyVerdict = clone(loadFixture('confirmed-full'));
  emptyVerdict.ai_verdict = { verdict: '', confidence: NaN, reasons: [] };
  emptyVerdict.ai_verdict_source = '';
  assert.match(
    generateReport([emptyVerdict], OPTS),
    /- \*\*AI verdict \(advisory\):\*\* unknown \(confidence unknown, source: unknown\) — no reasons given/,
  );
});

test('HTML renders "Not scored" for a finding with no score and no vector (generator.js:708)', () => {
  const finding = clone(loadFixture('confirmed-full'));
  delete finding.cvss_score;
  delete finding.cvss_vector;
  const html = generateReport([finding], { ...OPTS, format: 'html' });
  assert.match(html, /Not scored/);
});

test('HTML renders "Not specified" when no generated_at is available (generator.js:797)', () => {
  const finding = clone(loadFixture('confirmed-full'));
  delete finding.created_at;
  const html = generateReport([finding], { programName: 'Lab Program', format: 'html' });
  assert.match(html, /Not specified/);
});

test('empty summary and JSONL reports fall back to "Unnamed Program" (generator.js:981, 1002)', () => {
  const summary = generateReport([], { format: 'summary' });
  assert.match(summary, /Bug Bounty Report Summary — Unnamed Program/);
  // The JSONL export carries no program name field, so the fallback
  // is pinned through the deterministic report id: it is derived
  // from the program name, and must match the summary's id, which
  // visibly used 'Unnamed Program'.
  const summaryId = /Report ID: (RPT-[0-9a-f]+)/.exec(summary)[1];
  const jsonl = generateReport([], { format: 'jsonl' });
  assert.match(jsonl, new RegExp(`"report_id":"${summaryId}"`));
});

// --- templates.js -------------------------------------------------------

test('renderSection names "the finding" and the section id when both are missing (templates.js:190, 193)', () => {
  // A synthetic template: heading null (so the section label falls
  // back to the section id) and a finding with no finding_id (so the
  // label falls back to 'the finding').
  const template = {
    name: 'synthetic',
    platform: 'Synthetic',
    sections: [
      { id: 'head', heading: null, fields: ['title'], required: true, required_fields: ['title'] },
    ],
  };
  assert.throws(
    () => renderTemplateReport(template, { description: 'x' }, {}),
    /Template "synthetic" requires field\(s\) "title" for section "head" but the finding does not provide them\./,
  );
});

test('renderTemplateReport falls back to "Unnamed Program" and "Not specified" (templates.js:214)', () => {
  const template = {
    name: 'synthetic',
    platform: 'Synthetic',
    sections: [
      { id: 'head', heading: null, fields: ['title'], required: true, required_fields: ['title'] },
    ],
  };
  const finding = { title: 'T', severity: 'high' };
  assert.equal(
    renderTemplateReport(template, finding, {}),
    '# T [HIGH]\n- **Program:** Unnamed Program\n- **Generated:** Not specified\n',
  );
  assert.equal(
    renderTemplateReport(template, finding, { programName: '   ', generatedAt: '' }),
    '# T [HIGH]\n- **Program:** Unnamed Program\n- **Generated:** Not specified\n',
  );
});
