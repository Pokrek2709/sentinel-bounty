// Tests for the tainted-php-command-execution detector
// (src/detection/tainted-php-command-execution.js, round 133).
// Positive cases must produce exactly one finding per
// sink call site with CWE-78 and evidence carrying the
// sink, the kind, and a non-empty notes string.
// Negative cases must produce zero findings. The
// detector runs on the PHP subset AST — it never reuses
// the JavaScript taint engine or the Python analyzer.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detector = require('../src/detection/tainted-php-command-execution.js');

const IDS = { session_id: 's1', target_id: 't1', asset_id: 'a1' };

function detect(source, extra) {
  const report = detector({ content: source, language: 'php', ...IDS, ...(extra || {}) });
  assert.equal(report.skipped, 0, `expected no skipped records, got errors: ${report.errors.join('; ')}`);
  return report.findings;
}

function detectSkipped(source) {
  const report = detector({ content: source, language: 'php', ...IDS });
  assert.equal(report.findings.length, 0);
  assert.equal(report.skipped, 1);
  return report;
}

test('detector: all six sinks flag $_GET (CWE-78)', () => {
  for (const sink of ['shell_exec', 'exec', 'system', 'passthru', 'popen', 'proc_open']) {
    const findings = detect(`<?php $out = ${sink}($_GET["c"]); ?>`);
    assert.equal(findings.length, 1, `${sink} should flag tainted input`);
    const finding = findings[0];
    assert.equal(finding.discovery_tool, 'tainted-php-command-execution');
    assert.equal(finding.vulnerability_type, 'command injection');
    assert.equal(finding.severity, 'high');
    assert.equal(finding.cwe_id, 'CWE-78');
    assert.equal(finding.evidence[0].type, 'ast-call');
    assert.equal(finding.evidence[0].kind, 'tainted-arg');
    assert.equal(finding.evidence[0].sink, sink);
    assert.deepEqual(finding.evidence[0].chain, ['_GET']);
    assert.match(finding.evidence[0].notes, new RegExp(sink));
    assert.equal(typeof finding.finding_id, 'string');
    assert.match(finding.finding_id, /^tainted-php-command-execution-[0-9a-f]{16}$/);
  }
});

test('detector: all superglobals are sources', () => {
  for (const global of ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES']) {
    const findings = detect(`<?php $out = shell_exec($${global}["c"]); ?>`);
    assert.equal(findings.length, 1, `$${global} should be a source`);
    assert.deepEqual(findings[0].evidence[0].chain, [global]);
  }
});

test('detector: $_SERVER, $_SESSION, $GLOBALS and $_ENV are NOT sources', () => {
  for (const global of ['_SERVER', '_SESSION', 'GLOBALS', '_ENV']) {
    assert.equal(detect(`<?php $out = shell_exec($${global}["c"]); ?>`).length, 0,
      `$${global} must not be a source`);
  }
});

test('detector: file_get_contents php://input is a source', () => {
  const findings = detect('<?php $d = file_get_contents("php://input"); $out = shell_exec($d); ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['php://input', 'd']);
});

test('detector: only argument 0 is judged', () => {
  assert.equal(detect('<?php $out = exec("ls", $_GET["o"]); ?>').length, 0,
    'a tainted second argument is data, not a command');
  assert.equal(detect('<?php $out = exec($_GET["c"], $o, $r); ?>').length, 1);
});

test('detector: the named command: keyword is judged', () => {
  const findings = detect('<?php $out = exec(command: $_GET["c"]); ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['_GET']);
});

test('detector: concatenation and interpolation are flagged', () => {
  assert.equal(detect('<?php $out = shell_exec("ls " . $_GET["d"]); ?>').length, 1);
  assert.equal(detect('<?php $out = shell_exec("ls {$_GET[\'d\']}"); ?>').length, 1);
});

test('detector: the backtick operator is a shell_exec sink', () => {
  const findings = detect('<?php $out = `ls $_GET["f"]`; ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'shell_exec');
  assert.equal(findings[0].evidence[0].form, 'backtick');
  assert.match(findings[0].title, /backtick/);
  assert.deepEqual(findings[0].evidence[0].chain, ['_GET']);
});

test('detector: backtick with {$...} interpolation is flagged', () => {
  assert.equal(detect('<?php $out = `ls {$_GET["f"]}`; ?>').length, 1);
});

test('detector: a constant backtick string is clean', () => {
  assert.equal(detect('<?php $out = `id`; ?>').length, 0);
  assert.equal(detect('<?php $out = `ls -la`; ?>').length, 0);
});

test('detector: a double-quoted string executes nothing', () => {
  assert.equal(detect('<?php $s = "ls {$_GET[\'f\']}"; ?>').length, 0);
});

test('detector: a constant argument is clean', () => {
  assert.equal(detect('<?php $out = shell_exec("ls -la"); ?>').length, 0);
  assert.equal(detect('<?php $c = "ls"; $out = shell_exec($c); ?>').length, 0);
});

test('detector: a use function alias is flagged with ANY argument', () => {
  const findings = detect('<?php use function shell_exec as se; $out = se($_GET["c"]); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].kind, 'aliased-call');
  assert.equal(findings[0].evidence[0].sink, 'shell_exec');
  const cleanAlias = detect('<?php use function shell_exec as se; $out = se("ls"); ?>');
  assert.equal(cleanAlias.length, 1, 'an aliased sink reports with any argument');
  assert.equal(cleanAlias[0].evidence[0].kind, 'aliased-call');
});

test('detector: use function aliases resolve case-insensitively', () => {
  const upperCall = detect('<?php use function shell_exec as se; $out = SE($_GET["c"]); ?>');
  assert.equal(upperCall.length, 1, 'an alias declared lower and called UPPER is the same binding');
  assert.equal(upperCall[0].evidence[0].kind, 'aliased-call');
  const upperDecl = detect('<?php use function SHELL_EXEC as SE; $out = se($_GET["c"]); ?>');
  assert.equal(upperDecl.length, 1, 'an alias declared UPPER and called lower is the same binding');
  assert.equal(upperDecl[0].evidence[0].kind, 'aliased-call');
});

test('detector: a fully-qualified sink is flagged', () => {
  assert.equal(detect('<?php $out = \\shell_exec($_GET["c"]); ?>').length, 1);
});

test('detector: a qualified (namespaced) sink is NOT a sink', () => {
  assert.equal(detect('<?php $out = Foo\\shell_exec($_GET["c"]); ?>').length, 0);
});

test('detector: sink names resolve case-insensitively', () => {
  assert.equal(detect('<?php $out = SHELL_EXEC($_GET["c"]); ?>').length, 1,
    'SHELL_EXEC is the same sink (round 133 analyzer fix)');
  assert.equal(detect('<?php $out = Exec($_GET["c"]); ?>').length, 1);
  assert.equal(detect('<?php $out = Foo\\SHELL_EXEC($_GET["c"]); ?>').length, 0,
    'a qualified name is still not a sink');
});

test('detector: escapeshellarg / escapeshellcmd cleanse', () => {
  assert.equal(detect('<?php $out = shell_exec("ls " . escapeshellarg($_GET["f"])); ?>').length, 0);
  assert.equal(detect('<?php $out = shell_exec(escapeshellcmd($_GET["c"])); ?>').length, 0);
  assert.equal(detect('<?php $out = shell_exec(escapeshellarg($_GET["c"])); ?>').length, 0,
    'escapeshellarg quotes the value as one argument');
});

test('detector: sanitizer calls resolve case-insensitively', () => {
  assert.equal(detect('<?php $out = shell_exec(ESCAPESHELLARG($_GET["c"])); ?>').length, 0,
    'ESCAPESHELLARG cleanses (round 133 analyzer fix)');
});

test('detector: scalar sanitizers cleanse', () => {
  assert.equal(detect('<?php $out = shell_exec(intval($_GET["n"])); ?>').length, 0);
  assert.equal(detect('<?php $out = shell_exec((int) $_GET["n"]); ?>').length, 0);
  assert.equal(detect('<?php $out = shell_exec((float) $_GET["n"]); ?>').length, 0);
  assert.equal(detect('<?php $out = shell_exec((bool) $_GET["b"]); ?>').length, 0);
});

test('detector: (string), strval, addslashes, htmlspecialchars, json_encode do NOT cleanse', () => {
  assert.equal(detect('<?php $out = shell_exec((string) $_GET["c"]); ?>').length, 1,
    'a (string) cast returns the same attacker string');
  assert.equal(detect('<?php $out = shell_exec(strval($_GET["c"])); ?>').length, 1);
  assert.equal(detect('<?php $out = shell_exec(addslashes($_GET["c"])); ?>').length, 1,
    'addslashes escapes quotes, not shell metacharacters');
  assert.equal(detect('<?php $out = shell_exec(htmlspecialchars($_GET["c"])); ?>').length, 1);
  assert.equal(detect('<?php $out = shell_exec(json_encode($_GET["c"])); ?>').length, 1,
    'a double-quoted shell word still expands $(...) and backticks');
});

test('detector: proc_open with an array command is clean (no shell)', () => {
  assert.equal(detect('<?php $p = proc_open(["ls", $_GET["a"]], $d, $pipes); ?>').length, 0,
    'array elements are argv, not a command line');
  assert.equal(detect('<?php $p = proc_open(command: ["ls", $_GET["a"]], descriptorspec: $d, pipes: $pipes); ?>').length, 0,
    'the array gate also applies to the named command: keyword');
});

test('detector: proc_open with a string command is flagged', () => {
  assert.equal(detect('<?php $p = proc_open($_GET["c"], $d, $pipes); ?>').length, 1);
  assert.equal(detect('<?php $p = proc_open("ls " . $_GET["a"], $d, $pipes); ?>').length, 1);
});

test('detector: pcntl_exec is out of scope (no shell)', () => {
  assert.equal(detect('<?php pcntl_exec($_GET["p"], ["a"]); ?>').length, 0);
});

test('detector: a variable function call is not modeled', () => {
  assert.equal(detect('<?php $f = "shell_exec"; $out = $f($_GET["c"]); ?>').length, 0);
});

test('detector: ISSET / EMPTY resolve case-insensitively', () => {
  assert.equal(detect('<?php $flag = ISSET($_GET["a"]); $out = shell_exec($flag); ?>').length, 0,
    'ISSET returns a boolean, not taint (round 133 analyzer fix)');
});

test('detector: inter-procedural flow through a helper', () => {
  const findings = detect('<?php function run($c) { return shell_exec($c); } $out = run($_GET["c"]); ?>');
  assert.equal(findings.length, 1);
  // The chain restarts at the callee's parameter (the
  // analyzer binds a tainted parameter with its own name
  // as the chain root) — the same shape the unserialize
  // suite pins as ['d'].
  assert.deepEqual(findings[0].evidence[0].chain, ['c']);
});

test('detector: a helper never called is analyzed with parameters as sources', () => {
  const findings = detect('<?php function run($c) { return shell_exec($c); } ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['c']);
});

test('detector: one finding per sink site', () => {
  const findings = detect('<?php $a = shell_exec($_GET["a"]); $b = exec($_GET["b"]); ?>');
  assert.equal(findings.length, 2);
});

test('detector: findings are deterministic', () => {
  const source = '<?php $out = shell_exec($_GET["c"]); ?>';
  assert.deepEqual(detect(source), detect(source));
});

test('detector: a record with no content is skipped', () => {
  // An empty program is valid PHP with no findings — it
  // is NOT skipped; only a record with no content string
  // at all is skipped.
  assert.equal(detect('<?php ?>').length, 0);
  const report = detector({ content: '', language: 'php', ...IDS });
  assert.equal(report.skipped, 1);
});

test('detector: a non-PHP language is skipped', () => {
  const report = detector({ content: '<?php $out = shell_exec($_GET["c"]); ?>', language: 'javascript', ...IDS });
  assert.equal(report.findings.length, 0);
  assert.equal(report.skipped, 1);
});

test('detector: unparseable PHP is skipped', () => {
  detectSkipped('<?php $out = shell_exec( ; ?>');
});

test('detector: a batch record scans every result', () => {
  const report = detector({
    tool: 'batch-tool',
    results: [
      { content: '<?php $out = shell_exec($_GET["a"]); ?>', language: 'php', ...IDS },
      { content: '<?php $out = shell_exec("ls"); ?>', language: 'php', ...IDS },
    ],
  });
  assert.equal(report.skipped, 0, report.errors.join('; '));
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].discovery_tool, 'batch-tool');
});
