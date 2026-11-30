// Tests for the tainted-py-command-execution detector
// (src/detection/tainted-py-command-execution.js, round 130).
// Positive cases must produce exactly one finding per
// sink call site with CWE-78 and evidence carrying the
// sink, the kind, and a non-empty notes string.
// Negative cases must produce zero findings. The
// detector runs on the Python subset AST — it never
// reuses the JavaScript taint engine.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detector = require('../src/detection/tainted-py-command-execution.js');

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

test('detector: os.system on input() is flagged (CWE-78)', () => {
  const findings = detect('import os\n\ncmd = input()\nos.system(cmd)\n');
  assert.equal(findings.length, 1);
  const finding = findings[0];
  assert.equal(finding.discovery_tool, 'tainted-py-command-execution');
  assert.equal(finding.vulnerability_type, 'command injection');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cwe_id, 'CWE-78');
  assert.equal(finding.evidence[0].kind, 'tainted-arg');
  assert.equal(finding.evidence[0].sink, 'os.system');
  assert.deepEqual(finding.evidence[0].chain, ['input', 'cmd']);
  assert.match(finding.evidence[0].notes, /os\.system/);
  assert.equal(typeof finding.finding_id, 'string');
  assert.match(finding.finding_id, /^tainted-py-command-execution-[0-9a-f]{16}$/);
});

test('detector: os.system on a function parameter is flagged (fallback)', () => {
  const findings = detect('import os\n\ndef handle(cmd):\n    os.system(cmd)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'os.system');
  assert.equal(findings[0].evidence[0].kind, 'tainted-arg');
});

test('detector: os.system with a clean literal is not flagged', () => {
  const findings = detect('import os\n\nos.system("ls -la")\n');
  assert.equal(findings.length, 0);
});

test('detector: os.system with a keyword argument is flagged', () => {
  const findings = detect('import os\n\ndef handle(cmd):\n    os.system(command=cmd)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'os.system');
});

test('detector: os.popen on sys.argv is flagged', () => {
  const findings = detect('import os\nimport sys\n\nf = os.popen(sys.argv[1])\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'os.popen');
  assert.deepEqual(findings[0].evidence[0].chain, ['sys.argv']);
});

test('detector: os.execv judges the program path (arg 0)', () => {
  const flagged = detect('import os\n\ndef handle(path):\n    os.execv(path, ["prog"])\n');
  assert.equal(flagged.length, 1);
  assert.equal(flagged[0].evidence[0].sink, 'os.execv');

  // A tainted argv element with a clean path is not a
  // command injection — the argument is data, not a
  // program to run.
  const clean = detect('import os\n\ndef handle(arg):\n    os.execv("/bin/echo", ["echo", arg])\n');
  assert.equal(clean.length, 0);
});

test('detector: os.spawnv judges the program path (arg 1, not the mode)', () => {
  const flagged = detect('import os\n\ndef handle(path):\n    os.spawnv(os.P_WAIT, path, ["prog"])\n');
  assert.equal(flagged.length, 1);
  assert.equal(flagged[0].evidence[0].sink, 'os.spawnv');

  // A tainted mode with a clean path is not flagged.
  const clean = detect('import os\n\ndef handle(mode):\n    os.spawnv(mode, "/bin/echo", ["echo"])\n');
  assert.equal(clean.length, 0);
});

test('detector: subprocess.run needs shell=True to flag', () => {
  const flagged = detect('import subprocess\n\ndef handle(cmd):\n    subprocess.run(cmd, shell=True)\n');
  assert.equal(flagged.length, 1);
  assert.equal(flagged[0].evidence[0].sink, 'subprocess.run');

  const shellOne = detect('import subprocess\n\ndef handle(cmd):\n    subprocess.run(cmd, shell=1)\n');
  assert.equal(shellOne.length, 1, 'shell=1 is a truthy constant shell');

  const noShell = detect('import subprocess\n\ndef handle(cmd):\n    subprocess.run(cmd)\n');
  assert.equal(noShell.length, 0, 'no shell keyword means the default shell=False');

  const shellFalse = detect('import subprocess\n\ndef handle(cmd):\n    subprocess.run(cmd, shell=False)\n');
  assert.equal(shellFalse.length, 0, 'shell=False is clean');

  const shellZero = detect('import subprocess\n\ndef handle(cmd):\n    subprocess.run(cmd, shell=0)\n');
  assert.equal(shellZero.length, 0, 'shell=0 is a falsy constant');

  const shellNone = detect('import subprocess\n\ndef handle(cmd):\n    subprocess.run(cmd, shell=None)\n');
  assert.equal(shellNone.length, 0, 'shell=None is falsy');

  const shellVar = detect('import subprocess\n\ndef handle(cmd, flag):\n    subprocess.run(cmd, shell=flag)\n');
  assert.equal(shellVar.length, 1, 'a shell variable is unknown and is flagged');
});

test('detector: subprocess.call / Popen / check_output follow the shell gate', () => {
  const call = detect('import subprocess\n\ndef handle(cmd):\n    subprocess.call(cmd, shell=True)\n');
  assert.equal(call.length, 1);
  assert.equal(call[0].evidence[0].sink, 'subprocess.call');

  const popen = detect('import subprocess\n\ndef handle(cmd):\n    p = subprocess.Popen(cmd, shell=True)\n');
  assert.equal(popen.length, 1);
  assert.equal(popen[0].evidence[0].sink, 'subprocess.Popen');

  const checkOutput = detect('import subprocess\n\ndef handle(cmd):\n    out = subprocess.check_output(cmd)\n');
  assert.equal(checkOutput.length, 0, 'check_output without shell is clean');
});

test('detector: subprocess.getoutput always uses a shell', () => {
  const findings = detect('import subprocess\n\ndef handle(cmd):\n    out = subprocess.getoutput(cmd)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'subprocess.getoutput');
});

test('detector: module and from-import aliases resolve', () => {
  const alias = detect('import os as o\n\ndef handle(cmd):\n    o.system(cmd)\n');
  assert.equal(alias.length, 1);
  assert.equal(alias[0].evidence[0].sink, 'os.system');

  const fromImport = detect('from os import system\n\ndef handle(cmd):\n    system(cmd)\n');
  assert.equal(fromImport.length, 1);
  assert.equal(fromImport[0].evidence[0].sink, 'os.system');
  assert.equal(fromImport[0].evidence[0].kind, 'aliased-call');

  const subAlias = detect('import subprocess as sp\n\ndef handle(cmd):\n    sp.run(cmd, shell=True)\n');
  assert.equal(subAlias.length, 1);
  assert.equal(subAlias[0].evidence[0].sink, 'subprocess.run');

  const subFrom = detect('from subprocess import run\n\ndef handle(cmd):\n    run(cmd, shell=True)\n');
  assert.equal(subFrom.length, 1);
  assert.equal(subFrom[0].evidence[0].sink, 'subprocess.run');
  assert.equal(subFrom[0].evidence[0].kind, 'aliased-call');

  // An aliased sink reports with ANY argument — even a
  // clean one, because the binding proves the call IS
  // the sink.
  const aliasedClean = detect('from os import system\n\nsystem("ls")\n');
  assert.equal(aliasedClean.length, 1);
  assert.equal(aliasedClean[0].evidence[0].kind, 'aliased-call');
});

test('detector: a bare system() with no binding is not a sink', () => {
  const findings = detect('def handle(cmd):\n    system(cmd)\n');
  assert.equal(findings.length, 0, 'an unbound bare name is too generic to attribute');
  const runFindings = detect('def handle(cmd):\n    run(cmd, shell=True)\n');
  assert.equal(runFindings.length, 0);
});

test('detector: taint flows inter-procedurally', () => {
  const findings = detect('import os\n\ndef build(cmd):\n    return "ls " + cmd\n\ndef handle(user):\n    os.system(build(user))\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'os.system');
});

test('detector: Flask request attributes are sources', () => {
  const findings = detect('import os\n\ndef handle():\n    cmd = request.args["q"]\n    os.system(cmd)\n');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['request', 'cmd']);
});

test('detector: f-string interpolation carries taint', () => {
  const findings = detect('import os\n\ndef handle(name):\n    os.system(f"ls {name}")\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'os.system');
});

test('detector: shlex.quote cleanses, str/json/decode do not', () => {
  const quoted = detect('import os\nimport shlex\n\ndef handle(cmd):\n    os.system(shlex.quote(cmd))\n');
  assert.equal(quoted.length, 0, 'shlex.quote is the canonical shell sanitizer');

  const joined = detect('import os\nimport shlex\n\ndef handle(cmd):\n    os.system(shlex.join(["ls", cmd]))\n');
  assert.equal(joined.length, 0, 'shlex.join quotes every element the same way');

  const quotedFrom = detect('import os\nfrom shlex import quote\n\ndef handle(cmd):\n    os.system(quote(cmd))\n');
  assert.equal(quotedFrom.length, 0);

  const intClean = detect('import os\n\ndef handle(n):\n    os.system(int(n))\n');
  assert.equal(intClean.length, 0, 'int() produces a scalar, not a command string');

  const strDirty = detect('import os\n\ndef handle(cmd):\n    os.system(str(cmd))\n');
  assert.equal(strDirty.length, 1, 'str() returns the same attacker string');

  const jsonDirty = detect('import os\nimport json\n\ndef handle(cmd):\n    os.system(json.loads(cmd))\n');
  assert.equal(jsonDirty.length, 1, 'json.loads can return an attacker string');

  const decodeDirty = detect('import os\n\ndef handle(blob):\n    os.system(blob.decode())\n');
  assert.equal(decodeDirty.length, 1, '.decode() returns the attacker bytes as a string');
});

test('detector: os.environ is not a source', () => {
  const findings = detect('import os\n\ncmd = os.environ["CMD"]\nos.system(cmd)\n');
  assert.equal(findings.length, 0);
});

test('detector: eval/exec are out of scope this round', () => {
  const evalFindings = detect('def handle(code):\n    eval(code)\n');
  assert.equal(evalFindings.length, 0, 'eval is CWE-94 code injection, a separate class');
  const execFindings = detect('def handle(code):\n    exec(code)\n');
  assert.equal(execFindings.length, 0);
});

test('detector: one finding per sink call site', () => {
  const findings = detect('import os\n\ndef handle(a, b):\n    os.system(a)\n    os.system(b)\n');
  assert.equal(findings.length, 2);
  const ids = new Set(findings.map((f) => f.finding_id));
  assert.equal(ids.size, 2, 'distinct sites get distinct ids');
});

test('detector: batch tool overrides discovery_tool', () => {
  const report = detector({
    tool: 'test-batch',
    results: [{ content: 'import os\n\ndef handle(cmd):\n    os.system(cmd)\n', language: 'python', ...IDS }],
  });
  assert.equal(report.skipped, 0);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].discovery_tool, 'test-batch');
});

test('detector: non-Python language is skipped, unparsable content is skipped', () => {
  const wrongLang = detector({ content: 'import os\nos.system("x")\n', language: 'javascript', ...IDS });
  assert.equal(wrongLang.findings.length, 0);
  assert.equal(wrongLang.skipped, 1);

  // A class definition fails the subset parser loudly.
  detectSkipped('import os\n\nclass Foo:\n    pass\n');
});

test('detector: findings are deterministic', () => {
  const source = 'import os\nimport subprocess\n\ndef handle(a, b):\n    os.system(a)\n    subprocess.run(b, shell=True)\n';
  const first = detect(source);
  const second = detect(source);
  assert.deepEqual(
    first.map((f) => f.finding_id),
    second.map((f) => f.finding_id),
  );
  assert.equal(first.length, 2);
});
