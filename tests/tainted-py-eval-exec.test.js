// Tests for the tainted-py-eval-exec detector
// (src/detection/tainted-py-eval-exec.js, round 132).
// Positive cases must produce exactly one finding per
// sink call site with CWE-94 and evidence carrying the
// sink, the kind, and a non-empty notes string.
// Negative cases must produce zero findings. The
// detector runs on the Python subset AST — it never
// reuses the JavaScript taint engine.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detector = require('../src/detection/tainted-py-eval-exec.js');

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

test('detector: eval on input() is flagged (CWE-94)', () => {
  const findings = detect('code = input()\neval(code)\n');
  assert.equal(findings.length, 1);
  const finding = findings[0];
  assert.equal(finding.discovery_tool, 'tainted-py-eval-exec');
  assert.equal(finding.vulnerability_type, 'code injection');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cwe_id, 'CWE-94');
  // A bare builtin call with no binding is a direct sink
  // call (the JavaScript engine's rule, applied to the
  // shared Python analyzer in this round): it reports
  // kind 'tainted-arg' only when its judged argument is
  // tainted. Only a bare name BOUND to the sink reports
  // kind 'aliased-call'.
  assert.equal(finding.evidence[0].kind, 'tainted-arg');
  assert.equal(finding.evidence[0].sink, 'eval');
  assert.deepEqual(finding.evidence[0].chain, ['input', 'code']);
  assert.match(finding.evidence[0].notes, /eval/);
  assert.equal(typeof finding.finding_id, 'string');
  assert.match(finding.finding_id, /^tainted-py-eval-exec-[0-9a-f]{16}$/);
});

test('detector: exec on a function parameter is flagged (fallback)', () => {
  const findings = detect('def handle(code):\n    exec(code)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'exec');
  assert.equal(findings[0].evidence[0].kind, 'tainted-arg');
});

test('detector: eval with a keyword argument is flagged', () => {
  const findings = detect('def handle(code):\n    eval(expression=code)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'eval');
});

test('detector: a bare eval with a clean literal is NOT flagged', () => {
  // An unbound bare name that is itself a sink judges
  // its argument like a member call: a clean literal is
  // not tainted, so there is no finding. Only a bare
  // name BOUND to the sink (from-import, assignment
  // alias) reports with any argument.
  const findings = detect('eval("1+1")\n');
  assert.equal(findings.length, 0);

  const execFindings = detect('exec("x = 1")\n');
  assert.equal(execFindings.length, 0);
});

test('detector: builtins.eval with a clean literal is NOT flagged (member call, tainted-arg only)', () => {
  const findings = detect('import builtins\n\nbuiltins.eval("1+1")\n');
  assert.equal(findings.length, 0, 'a member sink reports only when its judged argument is tainted');

  const flagged = detect('import builtins\n\ndef handle(code):\n    builtins.eval(code)\n');
  assert.equal(flagged.length, 1);
  assert.equal(flagged[0].evidence[0].sink, 'builtins.eval');
  assert.equal(flagged[0].evidence[0].kind, 'tainted-arg');
});

test('detector: __builtins__.eval / exec are sinks', () => {
  const evalFindings = detect('def handle(code):\n    __builtins__.eval(code)\n');
  assert.equal(evalFindings.length, 1);
  assert.equal(evalFindings[0].evidence[0].sink, '__builtins__.eval');
  assert.equal(evalFindings[0].evidence[0].kind, 'tainted-arg');

  const execFindings = detect('import builtins\n\ndef handle(code):\n    builtins.exec(code)\n');
  assert.equal(execFindings.length, 1);
  assert.equal(execFindings[0].evidence[0].sink, 'builtins.exec');
});

test('detector: from-import and assignment aliases resolve', () => {
  const fromImport = detect('from builtins import eval\n\ndef handle(code):\n    eval(code)\n');
  assert.equal(fromImport.length, 1);
  assert.equal(fromImport[0].evidence[0].sink, 'builtins.eval');
  assert.equal(fromImport[0].evidence[0].kind, 'aliased-call');

  const fromExec = detect('from builtins import exec\n\ndef handle(code):\n    exec(code)\n');
  assert.equal(fromExec.length, 1);
  assert.equal(fromExec[0].evidence[0].sink, 'builtins.exec');

  const assignAlias = detect('e = eval\n\ndef handle(code):\n    e(code)\n');
  assert.equal(assignAlias.length, 1);
  assert.equal(assignAlias[0].evidence[0].sink, 'eval');
  assert.equal(assignAlias[0].evidence[0].kind, 'aliased-call');
});

test('detector: exec on sys.argv is flagged', () => {
  const findings = detect('import sys\n\nexec(sys.argv[1])\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'exec');
  assert.deepEqual(findings[0].evidence[0].chain, ['sys.argv']);
});

test('detector: only argument 0 is judged — a tainted globals dict alone is not flagged', () => {
  const findings = detect('import builtins\n\ndef handle(g):\n    builtins.eval("1+1", g)\n');
  assert.equal(findings.length, 0, 'a tainted globals dict is data, not code');
});

test('detector: a restricted globals dict does NOT cleanse', () => {
  // A restricted __builtins__ is still flagged: Python
  // sandbox escapes are well documented, and the
  // detector cannot prove the sandbox holds. There is
  // no options gate on this detector.
  const restricted = detect('def handle(code):\n    eval(code, {"__builtins__": {}})\n');
  assert.equal(restricted.length, 1, 'restricted builtins is not a proven-safe option');

  const emptyGlobals = detect('def handle(code):\n    eval(code, {}, {})\n');
  assert.equal(emptyGlobals.length, 1);
});

test('detector: taint flows through compile() into eval; compile alone is not a sink', () => {
  const flagged = detect('def handle(code):\n    eval(compile(code, "<string>", "eval"))\n');
  assert.equal(flagged.length, 1);
  assert.equal(flagged[0].evidence[0].sink, 'eval');

  const alone = detect('def handle(code):\n    c = compile(code, "<string>", "eval")\n');
  assert.equal(alone.length, 0, 'compile produces a code object but does not execute it');
});

test('detector: taint flows inter-procedurally', () => {
  const findings = detect('def build(code):\n    return "x = " + code\n\ndef handle(user):\n    eval(build(user))\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'eval');
});

test('detector: Flask request attributes are sources', () => {
  const findings = detect('def handle():\n    code = request.args["q"]\n    eval(code)\n');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['request', 'code']);
});

test('detector: f-string interpolation carries taint', () => {
  const findings = detect('def handle(name):\n    eval(f"1 + {name}")\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'eval');
});

test('detector: scalar producers cleanse, str/json/decode/literal_eval do not', () => {
  const intClean = detect('def handle(n):\n    eval(int(n))\n');
  assert.equal(intClean.length, 0, 'int() produces a scalar, not code');

  const lenClean = detect('def handle(items):\n    eval(len(items))\n');
  assert.equal(lenClean.length, 0, 'len() produces a scalar, not code');

  const strDirty = detect('def handle(code):\n    eval(str(code))\n');
  assert.equal(strDirty.length, 1, 'str() returns the same attacker string');

  const jsonDirty = detect('import json\n\ndef handle(code):\n    eval(json.loads(code))\n');
  assert.equal(jsonDirty.length, 1, 'json.loads can return an attacker string');

  const decodeDirty = detect('def handle(blob):\n    eval(blob.decode())\n');
  assert.equal(decodeDirty.length, 1, '.decode() returns the attacker bytes as a string');

  const literalEvalDirty = detect('import ast\n\ndef handle(code):\n    eval(ast.literal_eval(code))\n');
  assert.equal(literalEvalDirty.length, 1, 'ast.literal_eval can return an attacker string literal, which eval then executes');
});

test('detector: os.environ is not a source', () => {
  const findings = detect('import os\n\ncode = os.environ["CODE"]\neval(code)\n');
  assert.equal(findings.length, 0);
});

test('detector: dynamic dispatch via getattr is out of scope', () => {
  const findings = detect('import builtins\n\ndef handle(code):\n    getattr(builtins, "eval")(code)\n');
  assert.equal(findings.length, 0, 'the analyzer cannot resolve a dynamically dispatched callee');
});

test('detector: a user-defined eval shadowing the builtin is still flagged (documented false positive)', () => {
  // The analyzer does not distinguish shadowing: a
  // module-level `def eval` is rare in real code, and
  // the call is still judged as the builtin with a
  // tainted argument. Documented in the detector doc,
  // not silently included.
  const findings = detect('def eval(x):\n    return x\n\ndef handle(code):\n    eval(code)\n');
  assert.equal(findings.length, 1);
});

test('detector: one finding per sink call site', () => {
  const findings = detect('def handle(a, b):\n    eval(a)\n    exec(b)\n');
  assert.equal(findings.length, 2);
  const ids = new Set(findings.map((f) => f.finding_id));
  assert.equal(ids.size, 2, 'distinct sites get distinct ids');
});

test('detector: batch tool overrides discovery_tool', () => {
  const report = detector({
    tool: 'test-batch',
    results: [{ content: 'def handle(code):\n    eval(code)\n', language: 'python', ...IDS }],
  });
  assert.equal(report.skipped, 0);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].discovery_tool, 'test-batch');
});

test('detector: non-Python language is skipped, unparsable content is skipped', () => {
  const wrongLang = detector({ content: 'eval("1+1")\n', language: 'javascript', ...IDS });
  assert.equal(wrongLang.findings.length, 0);
  assert.equal(wrongLang.skipped, 1);

  // A class definition fails the subset parser loudly.
  detectSkipped('class Foo:\n    pass\n');
});

test('detector: findings are deterministic', () => {
  const source = 'import builtins\n\ndef handle(a, b):\n    eval(a)\n    builtins.exec(b)\n';
  const first = detect(source);
  const second = detect(source);
  assert.deepEqual(
    first.map((f) => f.finding_id),
    second.map((f) => f.finding_id),
  );
  assert.equal(first.length, 2);
});
