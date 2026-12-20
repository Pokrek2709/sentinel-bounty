'use strict';
// Round 373: one-hop cross-function SSRF taint for
// go-unsafe-patterns — the named r370 field gap (Gitea +
// ZITADEL SSRF 0/2, URL taint crosses functions). Corpus:
// corpus/go-xfunc-ssrf/{positive,negative} (6+7 synthetic
// fixtures, manifest.json). Request source flows through a
// helper parameter and/or a helper return into an http
// sink; a host-allowlist / url.Parse+host-validation /
// validateURL sanitizer breaks taint; constant and config
// caller arguments stay silent. The two r370 advisory
// excerpts alone still carry no caller or request source,
// so excerpt-level SSRF field recall stays 0/2 honestly —
// the same helper shape with a request-tainted caller in
// the same file now hits. Broadening to every
// http.Get(variable) stays rejected (r370).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detector = require('../src/detection/go-unsafe-patterns');
const manifest = require('../corpus/go-xfunc-ssrf/manifest.json');
const field = require('../corpus/go-field/cases.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const CORPUS = path.join(__dirname, '..', 'corpus', 'go-xfunc-ssrf');

function runFile(rel) {
  const content = fs.readFileSync(path.join(CORPUS, rel), 'utf8');
  return detector({ content, filename: rel, ...IDS }, IDS);
}

function runText(content, filename) {
  return detector({ content, filename, ...IDS }, IDS);
}

test('xfunc positives: 6/6 caught as go-ssrf', () => {
  assert.equal(manifest.positive.length, 6);
  for (const entry of manifest.positive) {
    const result = runFile(entry.file);
    assert.equal(result.errors.length, 0, entry.file);
    const patterns = result.findings.map((f) => f.evidence[0].pattern);
    assert.ok(patterns.includes('go-ssrf'),
      `${entry.file} (${entry.shape}) must be caught, got ${patterns}`);
  }
});

test('xfunc negatives: 7/7 silent (sanitizer/constant/config)', () => {
  assert.equal(manifest.negative.length, 7);
  for (const entry of manifest.negative) {
    const result = runFile(entry.file);
    assert.deepEqual(result.findings, [],
      `${entry.file} (${entry.shape}) must stay silent`);
    assert.equal(result.errors.length, 0, entry.file);
  }
});

test('r370 SSRF excerpts: alone still 0/2, with tainted caller 2/2', () => {
  for (const id of ['gitea-ssrf', 'zitadel-ssrf']) {
    const c = field.cases.find((x) => x.id === id);
    const alone = runText(c.vulnerable, c.filename);
    assert.deepEqual(alone.findings, [],
      `${id} excerpt has no caller/source and must stay silent`);
    const fn = c.vulnerable.match(/func (\w+)/)[1];
    const withCaller = `${c.vulnerable}\n`
      + 'func handler(w http.ResponseWriter, r *http.Request) {\n'
      + `\tresp, _ := ${fn}(r.FormValue("url"))\n\t_ = resp\n}\n`;
    const hit = runText(withCaller, c.filename);
    assert.ok(hit.findings.some((f) => f.evidence[0].pattern === 'go-ssrf'),
      `${id} helper shape with a request-tainted caller must hit`);
  }
});

test('two hops and channel flow stay unproven by design', () => {
  const twoHop = [
    'package x',
    'import "net/http"',
    'func fetch(target string) (*http.Response, error) { return http.Get(target) }',
    'func relay(target string) (*http.Response, error) { return fetch(target) }',
    'func handler(w http.ResponseWriter, r *http.Request) {',
    '\tresp, _ := relay(r.FormValue("url"))',
    '\t_ = resp',
    '}',
  ].join('\n');
  // relay's parameter reaches fetch's sink only through a
  // second helper; one-hop summaries do not prove it. (The
  // direct caller of fetch here is relay, whose argument is
  // a parameter, not a request source.)
  assert.deepEqual(runText(twoHop, 'x.go').findings, []);
});
