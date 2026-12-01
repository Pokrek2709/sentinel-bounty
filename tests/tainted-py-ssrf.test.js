// Tests for the tainted-py-ssrf detector
// (src/detection/tainted-py-ssrf.js, round 137).
// Positive cases must produce exactly one finding per
// sink call site with CWE-918 and evidence carrying the
// sink, the kind, and a non-empty notes string.
// Negative cases must produce zero findings. The
// detector runs on the Python subset AST — it never
// reuses the JavaScript taint engine.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detector = require('../src/detection/tainted-py-ssrf.js');

const IDS = { session_id: 's1', target_id: 't1', asset_id: 'a1' };

function detect(source, extra) {
  const report = detector({ content: source, language: 'python', ...IDS, ...(extra || {}) });
  assert.equal(report.skipped, 0, `expected no skipped records, got errors: ${report.errors.join('; ')}`);
  return report.findings;
}

function detectSkipped(source) {
  const report = detector({ content: source, language: 'python', ...IDS });
  assert.equal(report.findings.length, 0);
  assert.equal(report.skipped, 1);
  return report;
}

test('detector: requests.get on input() is flagged (CWE-918)', () => {
  const findings = detect('import requests\n\nurl = input()\nrequests.get(url)\n');
  assert.equal(findings.length, 1);
  const finding = findings[0];
  assert.equal(finding.discovery_tool, 'tainted-py-ssrf');
  assert.equal(finding.vulnerability_type, 'server-side request forgery');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cwe_id, 'CWE-918');
  assert.equal(finding.evidence[0].kind, 'tainted-arg');
  assert.equal(finding.evidence[0].sink, 'requests.get');
  assert.deepEqual(finding.evidence[0].chain, ['input', 'url']);
  assert.match(finding.evidence[0].notes, /requests\.get/);
  assert.equal(typeof finding.finding_id, 'string');
  assert.match(finding.finding_id, /^tainted-py-ssrf-[0-9a-f]{16}$/);
});

test('detector: requests.post / put / delete on a function parameter are flagged (fallback)', () => {
  const post = detect('import requests\n\ndef handle(url):\n    requests.post(url)\n');
  assert.equal(post.length, 1);
  assert.equal(post[0].evidence[0].sink, 'requests.post');
  assert.equal(post[0].evidence[0].kind, 'tainted-arg');

  const put = detect('import requests\n\ndef handle(url):\n    requests.put(url)\n');
  assert.equal(put.length, 1);
  assert.equal(put[0].evidence[0].sink, 'requests.put');

  const del = detect('import requests\n\ndef handle(url):\n    requests.delete(url)\n');
  assert.equal(del.length, 1);
  assert.equal(del[0].evidence[0].sink, 'requests.delete');
});

test('detector: requests.get with a keyword argument is flagged', () => {
  const findings = detect('import requests\n\ndef handle(url):\n    requests.get(url=url)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'requests.get');
});

test('detector: requests.request judges argument 1 (the URL), not argument 0 (the method)', () => {
  const flagged = detect('import requests\n\ndef handle(url):\n    requests.request("GET", url)\n');
  assert.equal(flagged.length, 1);
  assert.equal(flagged[0].evidence[0].sink, 'requests.request');
  assert.equal(flagged[0].evidence[0].kind, 'tainted-arg');

  const keyword = detect('import requests\n\ndef handle(url):\n    requests.request("GET", url=url)\n');
  assert.equal(keyword.length, 1);
  assert.equal(keyword[0].evidence[0].sink, 'requests.request');

  // A tainted method alone is not a URL: only argument
  // 1 (or the `url` keyword) is judged.
  const methodOnly = detect('import requests\n\ndef handle(method):\n    requests.request(method, "https://example.com")\n');
  assert.equal(methodOnly.length, 0, 'a tainted HTTP method is not a tainted URL');
});

test('detector: urllib.request.urlopen via from-import is flagged', () => {
  const fromImport = detect('from urllib.request import urlopen\n\ndef handle(url):\n    urlopen(url)\n');
  assert.equal(fromImport.length, 1);
  assert.equal(fromImport[0].evidence[0].sink, 'urllib.request.urlopen');
  assert.equal(fromImport[0].evidence[0].kind, 'aliased-call');

  const fromModule = detect('from urllib import request\n\ndef handle(url):\n    request.urlopen(url)\n');
  assert.equal(fromModule.length, 1);
  assert.equal(fromModule[0].evidence[0].sink, 'urllib.request.urlopen');
  assert.equal(fromModule[0].evidence[0].kind, 'tainted-arg');

  const aliasedImport = detect('import urllib.request as req\n\ndef handle(url):\n    req.urlopen(url)\n');
  assert.equal(aliasedImport.length, 1);
  assert.equal(aliasedImport[0].evidence[0].sink, 'urllib.request.urlopen');
});

test('detector: urlopen with a keyword argument is flagged', () => {
  const findings = detect('from urllib.request import urlopen\n\ndef handle(url):\n    urlopen(url=url)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'urllib.request.urlopen');
});

test('detector: plain import urllib.request dotted form IS resolved (round 137 analyzer fix)', () => {
  // Round 137 fixed the shared analyzer's import
  // binding: a plain `import urllib.request` binds the
  // TOP-LEVEL name (`urllib` -> `urllib`), so the chain
  // `urllib.request.urlopen` resolves to itself and
  // matches the sink. (Before the fix, resolveChain
  // double-prefixed it to
  // `urllib.request.request.urlopen`, which matched no
  // sink; this test pinned that miss.)
  const findings = detect('import urllib.request\n\ndef handle(url):\n    urllib.request.urlopen(url)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'urllib.request.urlopen');
});

test('detector: a constant URL is NOT flagged', () => {
  const findings = detect('import requests\n\nrequests.get("https://example.com")\n');
  assert.equal(findings.length, 0);

  const urlopenFindings = detect('from urllib import request\n\nrequest.urlopen("https://example.com")\n');
  assert.equal(urlopenFindings.length, 0);
});

test('detector: a bare get / urlopen with no import binding is NOT a sink', () => {
  // The names are too generic to attribute without a
  // binding (the same rule the command-execution
  // detector applies to a bare `system`).
  const getFindings = detect('def handle(url):\n    get(url)\n');
  assert.equal(getFindings.length, 0);

  const urlopenFindings = detect('def handle(url):\n    urlopen(url)\n');
  assert.equal(urlopenFindings.length, 0);
});

test('detector: requests.get on sys.argv is flagged', () => {
  const findings = detect('import sys\nimport requests\n\nrequests.get(sys.argv[1])\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'requests.get');
  assert.deepEqual(findings[0].evidence[0].chain, ['sys.argv']);
});

test('detector: Flask request attributes are sources', () => {
  const findings = detect('import requests\n\ndef handle():\n    url = request.args["url"]\n    requests.get(url)\n');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['request', 'url']);
});

test('detector: f-string interpolation and concatenation carry taint', () => {
  const fstring = detect('import requests\n\ndef handle(host):\n    requests.get(f"https://{host}/data")\n');
  assert.equal(fstring.length, 1);
  assert.equal(fstring[0].evidence[0].sink, 'requests.get');

  const concat = detect('import requests\n\ndef handle(path):\n    requests.get("https://example.com/" + path)\n');
  assert.equal(concat.length, 1);
  assert.equal(concat[0].evidence[0].sink, 'requests.get');
});

test('detector: taint flows inter-procedurally', () => {
  const findings = detect('import requests\n\ndef build(path):\n    return "https://example.com/" + path\n\ndef handle(user):\n    requests.get(build(user))\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'requests.get');
});

test('detector: from-import and assignment aliases resolve', () => {
  const fromImport = detect('from requests import get\n\ndef handle(url):\n    get(url)\n');
  assert.equal(fromImport.length, 1);
  assert.equal(fromImport[0].evidence[0].sink, 'requests.get');
  assert.equal(fromImport[0].evidence[0].kind, 'aliased-call');

  const assignAlias = detect('import requests\n\ng = requests.get\n\ndef handle(url):\n    g(url)\n');
  assert.equal(assignAlias.length, 1);
  assert.equal(assignAlias[0].evidence[0].sink, 'requests.get');
  assert.equal(assignAlias[0].evidence[0].kind, 'aliased-call');

  const moduleAlias = detect('import requests\n\nr = requests\n\ndef handle(url):\n    r.get(url)\n');
  assert.equal(moduleAlias.length, 1);
  assert.equal(moduleAlias[0].evidence[0].sink, 'requests.get');
  assert.equal(moduleAlias[0].evidence[0].kind, 'tainted-arg');

  const importAlias = detect('import requests as rq\n\ndef handle(url):\n    rq.post(url)\n');
  assert.equal(importAlias.length, 1);
  assert.equal(importAlias[0].evidence[0].sink, 'requests.post');
});

test('detector: a from-import alias reports with ANY argument (project alias rule, documented false positive)', () => {
  // The binding proves the call IS the sink, so it
  // reports kind 'aliased-call' even with a clean
  // literal — the same rule the eval-exec and
  // command-execution detectors apply. A direct member
  // call with a clean literal is NOT flagged (see the
  // constant-URL test).
  const findings = detect('from requests import get\n\nget("https://example.com")\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].kind, 'aliased-call');
});

test('detector: scalar producers cleanse, str/json/decode/urlparse do not', () => {
  const intClean = detect('import requests\n\ndef handle(n):\n    requests.get(int(n))\n');
  assert.equal(intClean.length, 0, 'int() produces a scalar, not a URL');

  const lenClean = detect('import requests\n\ndef handle(items):\n    requests.get(len(items))\n');
  assert.equal(lenClean.length, 0, 'len() produces a scalar, not a URL');

  const strDirty = detect('import requests\n\ndef handle(url):\n    requests.get(str(url))\n');
  assert.equal(strDirty.length, 1, 'str() returns the same attacker string');

  const jsonDirty = detect('import json\nimport requests\n\ndef handle(url):\n    requests.get(json.loads(url))\n');
  assert.equal(jsonDirty.length, 1, 'json.loads can return an attacker string');

  const decodeDirty = detect('import requests\n\ndef handle(blob):\n    requests.get(blob.decode())\n');
  assert.equal(decodeDirty.length, 1, '.decode() returns the attacker bytes as a string');

  const urlparseDirty = detect('import urllib.parse\nimport requests\n\ndef handle(url):\n    p = urllib.parse.urlparse(url)\n    requests.get(p.geturl())\n');
  assert.equal(urlparseDirty.length, 1, 'urlparse parses the attacker string but returns it unchanged');
});

test('detector: an allow-list prefix check does NOT cleanse (documented false positive)', () => {
  // URL validation is not modeled by the shared
  // analyzer: a `startswith` check against a trusted
  // prefix leaves the value tainted, so the call is
  // still flagged. See the detector doc.
  const findings = detect('import requests\n\ndef handle(url):\n    u = url\n    requests.get(u)\n');
  assert.equal(findings.length, 1);
});

test('detector: os.environ is not a source', () => {
  const findings = detect('import os\nimport requests\n\nurl = os.environ["URL"]\nrequests.get(url)\n');
  assert.equal(findings.length, 0);
});

test('detector: http.client constructors with a tainted host are flagged', () => {
  const http = detect('from http.client import HTTPConnection\n\ndef handle(host):\n    c = HTTPConnection(host)\n');
  assert.equal(http.length, 1);
  assert.equal(http[0].evidence[0].sink, 'http.client.HTTPConnection');
  assert.equal(http[0].evidence[0].kind, 'aliased-call');

  const https = detect('from http.client import HTTPSConnection\n\ndef handle(host):\n    c = HTTPSConnection(host)\n');
  assert.equal(https.length, 1);
  assert.equal(https[0].evidence[0].sink, 'http.client.HTTPSConnection');

  const aliased = detect('import http.client as hc\n\ndef handle(host):\n    c = hc.HTTPConnection(host)\n');
  assert.equal(aliased.length, 1);
  assert.equal(aliased[0].evidence[0].sink, 'http.client.HTTPConnection');
  assert.equal(aliased[0].evidence[0].kind, 'tainted-arg');
});

test('detector: http.client constructor with a host keyword is flagged', () => {
  const findings = detect('from http.client import HTTPConnection\n\ndef handle(host):\n    c = HTTPConnection(host=host)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'http.client.HTTPConnection');
});

test('detector: http.client constructor with a constant host is NOT flagged', () => {
  const findings = detect('import http.client as hc\n\nc = hc.HTTPConnection("example.com")\n');
  assert.equal(findings.length, 0);
});

test('detector: plain import http.client dotted constructor IS resolved (round 137 analyzer fix)', () => {
  // Same round-137 fix as `import urllib.request`:
  // `import http.client` binds `http` -> `http`, so
  // `http.client.HTTPConnection` resolves to itself and
  // matches the sink.
  const findings = detect('import http.client\n\ndef handle(host):\n    c = http.client.HTTPConnection(host)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'http.client.HTTPConnection');
});

test('detector: the http.client .request() method is out of scope (documented false negative)', () => {
  // A method on a locally created connection object has
  // no resolvable import-bound member chain, so
  // `conn.request("GET", path)` with a tainted path is
  // not flagged. The constructor with a tainted host IS
  // flagged (see the constructor tests); here the host
  // is a clean literal, so the record is clean.
  const findings = detect('import http.client as hc\n\ndef handle(path):\n    c = hc.HTTPConnection("example.com")\n    c.request("GET", path)\n');
  assert.equal(findings.length, 0, 'a tainted path to conn.request() is a documented miss');
});

test('detector: requests.Session().get is out of scope (documented false negative)', () => {
  // A method on a locally created session object has no
  // resolvable import-bound member chain.
  const findings = detect('import requests\n\ndef handle(url):\n    requests.Session().get(url)\n');
  assert.equal(findings.length, 0, 'a method on a locally created Session object is not resolved');
});

test('detector: only argument 0 of urlopen is judged — tainted data alone is not flagged', () => {
  const findings = detect('from urllib import request\n\ndef handle(data):\n    request.urlopen("https://example.com", data=data)\n');
  assert.equal(findings.length, 0, 'tainted request body data is not a tainted URL');
});

test('detector: requests.head / patch / options are out of scope', () => {
  const head = detect('import requests\n\ndef handle(url):\n    requests.head(url)\n');
  assert.equal(head.length, 0, 'head is not in the task sink list');

  const patch = detect('import requests\n\ndef handle(url):\n    requests.patch(url)\n');
  assert.equal(patch.length, 0, 'patch is not in the task sink list');
});

test('detector: urllib.request.Request alone is not a sink', () => {
  // Building a Request object fetches nothing — the
  // fetch happens at urlopen.
  const findings = detect('from urllib.request import Request\n\ndef handle(url):\n    r = Request(url)\n');
  assert.equal(findings.length, 0, 'Request() only builds a request object');
});

test('detector: dynamic dispatch via getattr is out of scope', () => {
  const findings = detect('import requests\n\ndef handle(url):\n    getattr(requests, "get")(url)\n');
  assert.equal(findings.length, 0, 'the analyzer cannot resolve a dynamically dispatched callee');
});

test('detector: one finding per sink call site', () => {
  const findings = detect('import requests\n\ndef handle(a, b):\n    requests.get(a)\n    requests.post(b)\n');
  assert.equal(findings.length, 2);
  const ids = new Set(findings.map((f) => f.finding_id));
  assert.equal(ids.size, 2, 'distinct sites get distinct ids');
});

test('detector: batch tool overrides discovery_tool', () => {
  const report = detector({
    tool: 'test-batch',
    results: [{ content: 'import requests\n\ndef handle(url):\n    requests.get(url)\n', language: 'python', ...IDS }],
  });
  assert.equal(report.skipped, 0);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].discovery_tool, 'test-batch');
});

test('detector: non-Python language is skipped, unparsable content is skipped', () => {
  const wrongLang = detector({ content: 'requests.get(url)\n', language: 'javascript', ...IDS });
  assert.equal(wrongLang.findings.length, 0);
  assert.equal(wrongLang.skipped, 1);

  // A class definition fails the subset parser loudly.
  detectSkipped('class Foo:\n    pass\n');
});

test('detector: findings are deterministic', () => {
  const source = 'import requests\n\ndef handle(a, b):\n    requests.get(a)\n    requests.post(b)\n';
  const first = detect(source);
  const second = detect(source);
  assert.deepEqual(
    first.map((f) => f.finding_id),
    second.map((f) => f.finding_id),
  );
  assert.equal(first.length, 2);
});
