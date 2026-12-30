'use strict';
// nuclei-templates metadata corpus (round 497): metadata only,
// matcher shape counted, bodies/payloads never stored.
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  parseNucleiTemplate, parseNucleiMetadataDump,
  buildNucleiCorpus, queryNucleiCorpus,
} = require('../src/analysis/nuclei-template-metadata');
const { buildCveIndex, queryCveIndex } = require('../src/analysis/cve-duplicate-index');

const TEMPLATE = [
  'id: CVE-2024-12345',
  '',
  'info:',
  '  name: Example Parser Heap Overflow',
  '  author: example',
  '  severity: high',
  '  description: |',
  '    Synthetic description that must not be stored.',
  '  reference:',
  '    - https://example.invalid/advisory',
  '    - https://example.invalid/patch',
  '  classification:',
  '    cvss-score: 8.8',
  '    cve-id: CVE-2024-12345',
  '    cwe-id: CWE-122,CWE-787',
  '  metadata:',
  '    vendor: ExampleCo',
  '    product: example-parser',
  '  tags: cve,cve2024,parser,overflow',
  '',
  'http:',
  '  - method: GET',
  '    path:',
  '      - "{{BaseURL}}/synthetic-payload-path"',
  '    matchers-condition: and',
  '    matchers:',
  '      - type: word',
  '        words:',
  '          - "synthetic-matcher-word"',
  '      - type: status',
  '        status:',
  '          - 200',
  '      - type: word',
  '        negative: true',
  '        words:',
  '          - "not-this"',
  '    extractors:',
  '      - type: regex',
  '        regex:',
  '          - "synthetic-extractor"',
].join('\n');

const TEMPLATE2 = [
  'id: example-exposure',
  'info:',
  '  name: Example Exposure',
  '  severity: medium',
  '  tags: [exposure, config]',
  'dns:',
  '  - name: "{{FQDN}}"',
  '    type: TXT',
  '    matchers:',
  '      - type: word',
  '        words:',
  '          - "example"',
].join('\n');

test('parseNucleiTemplate keeps metadata + matcher shape only', () => {
  const t = parseNucleiTemplate(TEMPLATE);
  assert.equal(t.id, 'CVE-2024-12345');
  assert.equal(t.cveId, 'CVE-2024-12345');
  assert.equal(t.severity, 'high');
  assert.deepEqual(t.cwes, ['CWE-122', 'CWE-787']);
  assert.equal(t.cvssScore, 8.8);
  assert.equal(t.vendor, 'ExampleCo');
  assert.equal(t.referenceCount, 2);
  assert.deepEqual(t.protocols, ['http']);
  assert.deepEqual(t.matcherTypes, { word: 2, status: 1 });
  assert.equal(t.matcherCount, 3);
  assert.equal(t.extractorCount, 1);
  assert.equal(t.negativeMatchers, 1);
  assert.deepEqual(t.conditions, ['and']);
  const blob = JSON.stringify(t);
  assert.ok(!blob.includes('synthetic-payload-path'));
  assert.ok(!blob.includes('synthetic-matcher-word'));
  assert.ok(!blob.includes('synthetic-extractor'));
  assert.ok(!blob.includes('must not be stored'));
});

test('dangerous twin: no id / garbage parses to null, severity never guessed', () => {
  assert.equal(parseNucleiTemplate(''), null);
  assert.equal(parseNucleiTemplate('info:\n  name: No id here'), null);
  const t = parseNucleiTemplate('id: x-test\ninfo:\n  severity: catastrophic');
  assert.equal(t.severity, 'unknown');
  assert.equal(t.cveId, null);
});

test('buildNucleiCorpus aggregates denominator-honest stats', () => {
  const corpus = buildNucleiCorpus({ templateTexts: [TEMPLATE, TEMPLATE2, 'junk'] });
  assert.equal(corpus.stats.total, 2);
  assert.equal(corpus.stats.skipped, 1);
  assert.equal(corpus.stats.withCve, 1);
  assert.equal(corpus.stats.bySeverity.high, 1);
  assert.equal(corpus.stats.byCwe['CWE-787'], 1);
  assert.equal(corpus.stats.byMatcherType.word, 3);
  assert.equal(corpus.stats.byProtocol.dns, 1);
  assert.equal(corpus.finding, false);
});

test('queryNucleiCorpus signals known template, caveat attached', () => {
  const corpus = buildNucleiCorpus({ templateTexts: [TEMPLATE, TEMPLATE2] });
  const hit = queryNucleiCorpus(corpus, { cveId: 'cve-2024-12345' });
  assert.equal(hit.templateSignal, 'known-template-exists');
  assert.equal(hit.matches.length, 1);
  const miss = queryNucleiCorpus(corpus, { cwe: 'CWE-79' });
  assert.equal(miss.templateSignal, 'no-template-in-corpus');
  assert.ok(miss.caveat.includes('does not prove'));
  assert.equal(queryNucleiCorpus(corpus, {}).ok, false);
});

test('parseNucleiMetadataDump drops bodies from JSON dumps', () => {
  const out = parseNucleiMetadataDump([{
    id: 'CVE-2024-99999',
    info: {
      name: 'Dumped', severity: 'critical', tags: 'cve,rce',
      classification: { 'cve-id': 'CVE-2024-99999', 'cwe-id': 'CWE-78', 'cvss-score': 9.8 },
      reference: ['https://example.invalid'],
    },
    http: [{ path: ['/payload'] }],
  }, { info: { name: 'no id' } }]);
  assert.equal(out.length, 1);
  assert.equal(out[0].severity, 'critical');
  assert.deepEqual(out[0].protocols, ['http']);
  assert.ok(!JSON.stringify(out).includes('/payload'));
});

test('buildCveIndex with nuclei annotates, creates no entries', () => {
  const record = {
    cveMetadata: { cveId: 'CVE-2024-12345', state: 'PUBLISHED' },
    containers: { cna: { title: 'Heap overflow in example parser' } },
  };
  const index = buildCveIndex({
    cveRecords: [record],
    nuclei: { templateTexts: [TEMPLATE, TEMPLATE2] },
  });
  assert.equal(index.entries.length, 1);
  assert.equal(index.stats.withNucleiTemplate, 1);
  assert.equal(index.stats.nucleiCorpusSize, 2);
  const r = queryCveIndex(index, { cveId: 'CVE-2024-12345' });
  assert.equal(r.matches[0].nuclei.templateExists, true);
  assert.deepEqual(r.matches[0].nuclei.templateIds, ['CVE-2024-12345']);
  assert.equal(r.finding, false);
});

test('nuclei annotation composes with EPSS/KEV enrichment', () => {
  const record = {
    cveMetadata: { cveId: 'CVE-2024-12345', state: 'PUBLISHED' },
    containers: { cna: {
      title: 'Heap overflow',
      metrics: [{ cvssV3_1: { baseScore: 8.8, baseSeverity: 'HIGH' } }],
    } },
  };
  const index = buildCveIndex({
    cveRecords: [record],
    epss: 'cve,epss,percentile\nCVE-2024-12345,0.9,0.99',
    nuclei: buildNucleiCorpus({ templateTexts: [TEMPLATE] }),
  });
  assert.ok(index.entries[0].enrichment.priority.score > 0);
  assert.equal(index.entries[0].nuclei.templateExists, true);
});
