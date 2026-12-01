// Tests for the tainted-py-xpath detector
// (src/detection/tainted-py-xpath.js, round 139).
// Positive cases must produce exactly one finding per
// sink call site with CWE-643 and evidence carrying the
// sink, the kind, and a non-empty notes string.
// Negative cases must produce zero findings. The
// detector runs on the Python subset AST — it never
// reuses the JavaScript taint engine.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detector = require('../src/detection/tainted-py-xpath.js');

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

test('detector: lxml.etree.XPath on input() is flagged (CWE-643)', () => {
  const findings = detect('import lxml.etree\n\nexpr = input()\nq = lxml.etree.XPath(expr)\n');
  assert.equal(findings.length, 1);
  const finding = findings[0];
  assert.equal(finding.discovery_tool, 'tainted-py-xpath');
  assert.equal(finding.vulnerability_type, 'xpath injection');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cwe_id, 'CWE-643');
  assert.equal(finding.evidence[0].kind, 'tainted-arg');
  assert.equal(finding.evidence[0].sink, 'lxml.etree.XPath');
  assert.deepEqual(finding.evidence[0].chain, ['input', 'expr']);
  assert.match(finding.evidence[0].notes, /lxml\.etree\.XPath/);
  assert.equal(typeof finding.finding_id, 'string');
  assert.match(finding.finding_id, /^tainted-py-xpath-[0-9a-f]{16}$/);
});

test('detector: lxml.etree.XPath on a function parameter is flagged (fallback)', () => {
  const findings = detect('import lxml.etree\n\ndef handle(expr):\n    q = lxml.etree.XPath(expr)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'lxml.etree.XPath');
  assert.equal(findings[0].evidence[0].kind, 'tainted-arg');
});

test('detector: elementpath.select judges argument 1 (the expression), not argument 0 (the root)', () => {
  const flagged = detect('import elementpath\n\ndef handle(root, expr):\n    elementpath.select(root, expr)\n');
  assert.equal(flagged.length, 1);
  assert.equal(flagged[0].evidence[0].sink, 'elementpath.select');
  assert.equal(flagged[0].evidence[0].kind, 'tainted-arg');

  const keyword = detect('import elementpath\n\ndef handle(root, expr):\n    elementpath.select(root, path=expr)\n');
  assert.equal(keyword.length, 1);
  assert.equal(keyword[0].evidence[0].sink, 'elementpath.select');

  // A tainted root alone is not a tainted expression:
  // only argument 1 (or the `path` keyword) is judged.
  const rootOnly = detect('import elementpath\n\ndef handle(root):\n    elementpath.select(root, "//a")\n');
  assert.equal(rootOnly.length, 0, 'a tainted root is not a tainted XPath expression');
});

test('detector: lxml.etree.XPath with a keyword argument is flagged', () => {
  const findings = detect('import lxml.etree\n\ndef handle(expr):\n    q = lxml.etree.XPath(path=expr)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'lxml.etree.XPath');
});

test('detector: plain import lxml.etree dotted form IS resolved (round 137 analyzer fix)', () => {
  // A plain `import lxml.etree` binds the TOP-LEVEL
  // name (`lxml` -> `lxml`), so the chain
  // `lxml.etree.XPath` resolves to itself and matches
  // the sink.
  const findings = detect('import lxml.etree\n\ndef handle(expr):\n    q = lxml.etree.XPath(expr)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'lxml.etree.XPath');
});

test('detector: from lxml import etree resolves', () => {
  const findings = detect('from lxml import etree\n\ndef handle(expr):\n    q = etree.XPath(expr)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'lxml.etree.XPath');
  assert.equal(findings[0].evidence[0].kind, 'tainted-arg');
});

test('detector: from lxml.etree import XPath resolves (aliased-call)', () => {
  const findings = detect('from lxml.etree import XPath\n\ndef handle(expr):\n    q = XPath(expr)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'lxml.etree.XPath');
  assert.equal(findings[0].evidence[0].kind, 'aliased-call');
});

test('detector: import lxml.etree as et resolves', () => {
  const findings = detect('import lxml.etree as et\n\ndef handle(expr):\n    q = et.XPath(expr)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'lxml.etree.XPath');
  assert.equal(findings[0].evidence[0].kind, 'tainted-arg');
});

test('detector: plain import elementpath resolves', () => {
  const findings = detect('import elementpath\n\ndef handle(root, expr):\n    elementpath.select(root, expr)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'elementpath.select');
});

test('detector: from elementpath import select resolves (aliased-call)', () => {
  const findings = detect('from elementpath import select\n\ndef handle(root, expr):\n    elementpath.select(root, expr)\n');
  // Note: this source still calls the member form, so
  // it is a tainted-arg hit; the from-import form is
  // exercised by the next test.
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'elementpath.select');

  const bare = detect('from elementpath import select\n\ndef handle(root, expr):\n    select(root, expr)\n');
  assert.equal(bare.length, 1);
  assert.equal(bare[0].evidence[0].sink, 'elementpath.select');
  assert.equal(bare[0].evidence[0].kind, 'aliased-call');
});

test('detector: elementpath.select with a path keyword via from-import is flagged', () => {
  const findings = detect('from elementpath import select\n\ndef handle(root, expr):\n    select(root, path=expr)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'elementpath.select');
});

test('detector: assignment aliases resolve', () => {
  const alias = detect('import lxml.etree\n\nX = lxml.etree.XPath\n\ndef handle(expr):\n    q = X(expr)\n');
  assert.equal(alias.length, 1);
  assert.equal(alias[0].evidence[0].sink, 'lxml.etree.XPath');
  assert.equal(alias[0].evidence[0].kind, 'aliased-call');

  const moduleAlias = detect('import lxml.etree\n\net = lxml.etree\n\ndef handle(expr):\n    q = et.XPath(expr)\n');
  assert.equal(moduleAlias.length, 1);
  assert.equal(moduleAlias[0].evidence[0].sink, 'lxml.etree.XPath');
  assert.equal(moduleAlias[0].evidence[0].kind, 'tainted-arg');

  const selectAlias = detect('import elementpath\n\ns = elementpath.select\n\ndef handle(root, expr):\n    s(root, expr)\n');
  assert.equal(selectAlias.length, 1);
  assert.equal(selectAlias[0].evidence[0].sink, 'elementpath.select');
  assert.equal(selectAlias[0].evidence[0].kind, 'aliased-call');
});

test('detector: a constant expression is NOT flagged', () => {
  const xpath = detect('import lxml.etree\n\nq = lxml.etree.XPath("//a/b")\n');
  assert.equal(xpath.length, 0);

  const select = detect('import elementpath\n\ndef handle(root):\n    elementpath.select(root, "//a")\n');
  assert.equal(select.length, 0);
});

test('detector: a bare XPath / select with no import binding is NOT a sink', () => {
  // The names are too generic to attribute without a
  // binding (the same rule the SSRF detector applies
  // to a bare `get` / `urlopen`).
  const xpathFindings = detect('def handle(expr):\n    q = XPath(expr)\n');
  assert.equal(xpathFindings.length, 0);

  const selectFindings = detect('def handle(root, expr):\n    select(root, expr)\n');
  assert.equal(selectFindings.length, 0);
});

test('detector: lxml.etree.XPath on sys.argv is flagged', () => {
  const findings = detect('import sys\nimport lxml.etree\n\nq = lxml.etree.XPath(sys.argv[1])\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'lxml.etree.XPath');
  assert.deepEqual(findings[0].evidence[0].chain, ['sys.argv']);
});

test('detector: Flask request attributes are sources', () => {
  const findings = detect('import lxml.etree\n\ndef handle():\n    expr = request.args["expr"]\n    q = lxml.etree.XPath(expr)\n');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['request', 'expr']);
});

test('detector: f-string interpolation and concatenation carry taint', () => {
  const fstring = detect('import lxml.etree\n\ndef handle(name):\n    q = lxml.etree.XPath(f"//user[name=\'{name}\']")\n');
  assert.equal(fstring.length, 1);
  assert.equal(fstring[0].evidence[0].sink, 'lxml.etree.XPath');

  const concat = detect('import elementpath\n\ndef handle(root, name):\n    elementpath.select(root, "//user[name=\'" + name + "\']")\n');
  assert.equal(concat.length, 1);
  assert.equal(concat[0].evidence[0].sink, 'elementpath.select');
});

test('detector: taint flows inter-procedurally', () => {
  const findings = detect('import lxml.etree\n\ndef build(name):\n    return "//user[name=\'" + name + "\']"\n\ndef handle(user):\n    q = lxml.etree.XPath(build(user))\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'lxml.etree.XPath');
});

test('detector: a from-import alias reports with ANY argument (project alias rule, documented false positive)', () => {
  // The binding proves the call IS the sink, so it
  // reports kind 'aliased-call' even with a clean
  // literal — the same rule the SSRF and eval-exec
  // detectors apply. A direct member call with a clean
  // literal is NOT flagged (see the constant test).
  const findings = detect('from lxml.etree import XPath\n\nq = XPath("//a/b")\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].kind, 'aliased-call');
});

test('detector: scalar producers cleanse, str/json/decode do not', () => {
  const intClean = detect('import lxml.etree\n\ndef handle(n):\n    q = lxml.etree.XPath(int(n))\n');
  assert.equal(intClean.length, 0, 'int() produces a scalar, not an XPath expression');

  const lenClean = detect('import lxml.etree\n\ndef handle(items):\n    q = lxml.etree.XPath(len(items))\n');
  assert.equal(lenClean.length, 0, 'len() produces a scalar, not an XPath expression');

  const hashClean = detect('import elementpath\n\ndef handle(root, v):\n    elementpath.select(root, hash(v))\n');
  assert.equal(hashClean.length, 0, 'hash() produces a scalar, not an XPath expression');

  const strDirty = detect('import lxml.etree\n\ndef handle(expr):\n    q = lxml.etree.XPath(str(expr))\n');
  assert.equal(strDirty.length, 1, 'str() returns the same attacker string');

  const jsonDirty = detect('import json\nimport lxml.etree\n\ndef handle(expr):\n    q = lxml.etree.XPath(json.loads(expr))\n');
  assert.equal(jsonDirty.length, 1, 'json.loads can return an attacker string');

  const decodeDirty = detect('import lxml.etree\n\ndef handle(blob):\n    q = lxml.etree.XPath(blob.decode())\n');
  assert.equal(decodeDirty.length, 1, '.decode() returns the attacker bytes as a string');
});

test('detector: os.environ is not a source', () => {
  const findings = detect('import os\nimport lxml.etree\n\nexpr = os.environ["EXPR"]\nq = lxml.etree.XPath(expr)\n');
  assert.equal(findings.length, 0);
});

test('detector: the .xpath() method on a tree/element is out of scope (documented false negative)', () => {
  // A method on a locally created object has no
  // resolvable import-bound member chain, so
  // `tree.xpath(expr)` with a tainted expression is
  // not flagged. This is the MOST COMMON XPath shape
  // in real code, so it is a significant documented
  // miss — the same class of limit as the
  // `.request()` method in the SSRF detector.
  const findings = detect('import lxml.etree\n\ndef handle(tree, expr):\n    tree.xpath(expr)\n');
  assert.equal(findings.length, 0, 'a tainted expression to tree.xpath() is a documented miss');

  const element = detect('import lxml.etree\n\ndef handle(el, expr):\n    el.xpath(expr)\n');
  assert.equal(element.length, 0, 'a tainted expression to element.xpath() is a documented miss');
});

test('detector: lxml.etree.XPathEvaluator is out of scope', () => {
  // The evaluator constructor takes a document, not
  // an expression — the expression is supplied later
  // to the returned evaluator, which the analyzer
  // cannot see as a sink call.
  const findings = detect('import lxml.etree\n\ndef handle(doc):\n    e = lxml.etree.XPathEvaluator(doc)\n');
  assert.equal(findings.length, 0, 'XPathEvaluator takes a document, not an expression');

  const taintedDoc = detect('import sys\nimport lxml.etree\n\ne = lxml.etree.XPathEvaluator(sys.argv[1])\n');
  assert.equal(taintedDoc.length, 0, 'even a tainted document argument is not an expression');
});

test('detector: xml.etree.ElementTree has no XPath evaluation', () => {
  const findings = detect('import xml.etree.ElementTree\n\ndef handle(expr):\n    xml.etree.ElementTree.fromstring(expr)\n');
  assert.equal(findings.length, 0, 'ElementTree has no XPath sink');
});

test('detector: only the expression argument of elementpath.select is judged', () => {
  // Tainted root + clean expression: clean (member
  // form — the from-import bare form would report as
  // aliased-call under the project alias rule; see
  // the doc's false-positive section).
  const rootOnly = detect('import elementpath\n\ndef handle(root):\n    elementpath.select(root, path="//a")\n');
  assert.equal(rootOnly.length, 0, 'a tainted root with a clean path keyword is not flagged');
});

test('detector: one finding per sink call site', () => {
  const findings = detect('import lxml.etree\nimport elementpath\n\ndef handle(root, a, b):\n    q = lxml.etree.XPath(a)\n    elementpath.select(root, b)\n');
  assert.equal(findings.length, 2);
  const ids = new Set(findings.map((f) => f.finding_id));
  assert.equal(ids.size, 2, 'distinct sites get distinct ids');
  const sinks = new Set(findings.map((f) => f.evidence[0].sink));
  assert.deepEqual([...sinks].sort(), ['elementpath.select', 'lxml.etree.XPath']);
});

test('detector: batch tool overrides discovery_tool', () => {
  const report = detector({
    tool: 'test-batch',
    results: [{ content: 'import lxml.etree\n\ndef handle(expr):\n    q = lxml.etree.XPath(expr)\n', language: 'python', ...IDS }],
  });
  assert.equal(report.skipped, 0);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].discovery_tool, 'test-batch');
});

test('detector: batch input scans each record', () => {
  const report = detector({
    results: [
      { content: 'import lxml.etree\n\ndef handle(expr):\n    q = lxml.etree.XPath(expr)\n', language: 'python', ...IDS },
      { content: 'import lxml.etree\n\nq = lxml.etree.XPath("//a")\n', language: 'python', ...IDS },
    ],
  });
  assert.equal(report.skipped, 0);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].evidence[0].sink, 'lxml.etree.XPath');
});

test('detector: non-Python language is skipped, empty content is skipped, unparsable content is skipped', () => {
  const wrongLang = detector({ content: 'lxml.etree.XPath(expr)\n', language: 'javascript', ...IDS });
  assert.equal(wrongLang.findings.length, 0);
  assert.equal(wrongLang.skipped, 1);

  const empty = detector({ content: '   ', language: 'python', ...IDS });
  assert.equal(empty.findings.length, 0);
  assert.equal(empty.skipped, 1);

  // A class definition fails the subset parser loudly.
  detectSkipped('class Foo:\n    pass\n');
});

test('detector: findings are deterministic', () => {
  const source = 'import lxml.etree\nimport elementpath\n\ndef handle(root, a, b):\n    q = lxml.etree.XPath(a)\n    elementpath.select(root, b)\n';
  const first = detect(source);
  const second = detect(source);
  assert.deepEqual(
    first.map((f) => f.finding_id),
    second.map((f) => f.finding_id),
  );
  assert.equal(first.length, 2);
});

test('detector: a finding carries no literal value or source line', () => {
  const findings = detect('import lxml.etree\n\ndef handle(expr):\n    q = lxml.etree.XPath(expr)\n');
  assert.equal(findings.length, 1);
  const serialized = JSON.stringify(findings[0]);
  assert.ok(!serialized.includes('//user'), 'no literal expression text in the finding');
  assert.ok(!serialized.includes('lxml.etree.XPath(expr)'), 'no source line in the finding');
});

test('detector: non-object input throws DETECTOR_INVALID_INPUT', () => {
  assert.throws(() => detector(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detector('import lxml.etree\n'), /DETECTOR_INVALID_INPUT/);
});
