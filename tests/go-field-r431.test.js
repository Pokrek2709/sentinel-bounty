'use strict';
// Round 431: Go field-recall repair. Three of the seven r370
// misses close with narrow general shapes (fixtures
// corpus/go-field-r431, 6 positive + 8 negative):
// one-hop helper-parameter SQL flow, quota check-then-act
// TOCTOU counter, range-variable address capture. Field
// recall on the same 18 r370 excerpts: 11/18 -> 14/18,
// patched FP stays 0/12 (tests/go-field-recall.test.js).
// The four remaining misses are structural excerpt limits;
// this file pins the boundary explicitly: each excerpt alone
// stays silent, the same shape with the missing context in
// the same file (request-tainted caller / goroutine literal)
// hits, and the patched guard form stays silent even with
// context. Broadening to flag the bare excerpts (every
// http.Get(variable), every filepath.Join(a,b) return, every
// cross-method map write/read) stays rejected (r370).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detectors = {
  'go-unsafe-patterns': require('../src/detection/go-unsafe-patterns'),
  'go-race-patterns': require('../src/detection/go-race-patterns'),
};
const manifest = require('../corpus/go-field-r431/manifest.json');
const field = require('../corpus/go-field/cases.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const ROOT = path.join(__dirname, '..', 'corpus', 'go-field-r431');

function patterns(detector, content, filename = 'fixture.go') {
  const result = detectors[detector]({ content, filename, ...IDS }, IDS);
  assert.equal(result.errors.length, 0);
  return result.findings.map((f) => f.evidence[0].pattern);
}

test('r431 fixtures: 6/6 recall, 0/8 FP', () => {
  for (const entry of manifest.positive) {
    const content = fs.readFileSync(path.join(ROOT, entry.file), 'utf8');
    const detector = entry.pattern.startsWith('go-race')
      ? 'go-race-patterns' : 'go-unsafe-patterns';
    assert.ok(patterns(detector, content, entry.file).includes(entry.pattern),
      entry.file);
  }
  for (const entry of manifest.negative) {
    const content = fs.readFileSync(path.join(ROOT, entry.file), 'utf8');
    const detector = entry.pattern.startsWith('go-race')
      ? 'go-race-patterns' : 'go-unsafe-patterns';
    assert.deepEqual(patterns(detector, content, entry.file), [], entry.file);
  }
});

test('structural boundary SSRF: helper alone silent, request caller hits', () => {
  for (const id of ['gitea-ssrf', 'zitadel-ssrf']) {
    const c = field.cases.find((x) => x.id === id);
    assert.deepEqual(patterns('go-unsafe-patterns', c.vulnerable, c.filename), [], id);
    const withCaller = `${c.vulnerable}
func handler(w http.ResponseWriter, r *http.Request) {
	${c.vulnerable.includes('downloadReleaseAsset')
    ? 'downloadReleaseAsset(r.URL.Query().Get("url"))'
    : 'verifyDomain(r.FormValue("challenge"))'}
}
`;
    assert.ok(patterns('go-unsafe-patterns', withCaller, c.filename)
      .includes('go-ssrf'), `${id} with caller`);
  }
});

test('structural boundary vendor path: Join helper alone silent, tainted caller + sink hits, IsLocal guard silent', () => {
  const c = field.cases.find((x) => x.id === 'hugo-vendor-path');
  assert.deepEqual(patterns('go-unsafe-patterns', c.vulnerable, c.filename), []);
  const caller = `
func handler(w http.ResponseWriter, r *http.Request) {
	p := collectModulesTXT("/vendor", r.URL.Query().Get("p"))
	f, _ := os.Open(p)
	_ = f
}
`;
  assert.ok(patterns('go-unsafe-patterns', c.vulnerable + caller, c.filename)
    .includes('go-path-traversal'));
  // Patched form (filepath.IsLocal) stays silent with the
  // same caller context: the guard is recognized file-wide.
  const patchedCaller = caller.replace('p := collectModulesTXT', 'p, _ := collectModulesTXT');
  assert.deepEqual(patterns('go-unsafe-patterns', c.patched + patchedCaller, c.filename), []);
});

test('structural boundary API-contract map: cross-method alone silent, goroutine write hits', () => {
  const c = field.cases.find((x) => x.id === 'otel-map-race');
  assert.deepEqual(patterns('go-race-patterns', c.vulnerable, c.filename), []);
  const withGoroutine = `${c.vulnerable}
func (s *bridgeSpan) Fill(items map[string]string) {
	go func() {
		for k, v := range items {
			s.extraBaggageItems[k] = v
		}
	}()
}
`;
  assert.ok(patterns('go-race-patterns', withGoroutine, c.filename)
    .includes('go-race-map'));
  assert.deepEqual(patterns('go-race-patterns', c.patched, c.filename), []);
});
