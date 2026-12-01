// Tests for the tainted-php-path-traversal detector
// (src/detection/tainted-php-path-traversal.js, round 137).
// Positive cases must produce exactly one finding per
// sink call site with CWE-22 and evidence carrying the
// sink, the kind, and a non-empty notes string.
// Negative cases must produce zero findings. The
// detector runs on the PHP subset AST — it never reuses
// the JavaScript taint engine or the Python analyzer.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detector = require('../src/detection/tainted-php-path-traversal.js');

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

test('detector: fopen flags a tainted path (CWE-22)', () => {
  const findings = detect('<?php $f = fopen($_GET["f"], "r"); ?>');
  assert.equal(findings.length, 1);
  const finding = findings[0];
  assert.equal(finding.discovery_tool, 'tainted-php-path-traversal');
  assert.equal(finding.vulnerability_type, 'path traversal');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cwe_id, 'CWE-22');
  assert.equal(finding.title, 'Path traversal: tainted data reaches fopen');
  assert.equal(finding.evidence[0].type, 'ast-call');
  assert.equal(finding.evidence[0].kind, 'tainted-arg');
  assert.equal(finding.evidence[0].sink, 'fopen');
  assert.deepEqual(finding.evidence[0].chain, ['_GET']);
  assert.match(finding.evidence[0].notes, /fopen/);
  assert.equal(typeof finding.finding_id, 'string');
  assert.match(finding.finding_id, /^tainted-php-path-traversal-[0-9a-f]{16}$/);
});

test('detector: all five sinks flag a tainted path', () => {
  const cases = {
    fopen: '<?php fopen($_GET["f"], "r"); ?>',
    readfile: '<?php readfile($_GET["f"]); ?>',
    file_get_contents: '<?php file_get_contents($_GET["f"]); ?>',
    file_put_contents: '<?php file_put_contents($_GET["f"], "x"); ?>',
    unlink: '<?php unlink($_GET["f"]); ?>',
  };
  for (const [sink, source] of Object.entries(cases)) {
    const findings = detect(source);
    assert.equal(findings.length, 1, `${sink} with a tainted path should be a finding`);
    assert.equal(findings[0].evidence[0].sink, sink);
    assert.equal(findings[0].evidence[0].kind, 'tainted-arg');
    assert.deepEqual(findings[0].evidence[0].chain, ['_GET']);
    assert.equal(findings[0].cwe_id, 'CWE-22');
  }
});

test('detector: all superglobals are sources', () => {
  for (const global of ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES']) {
    const findings = detect(`<?php readfile($${global}["f"]); ?>`);
    assert.equal(findings.length, 1, `$${global} should be a source`);
    assert.deepEqual(findings[0].evidence[0].chain, [global]);
  }
});

test('detector: $_SERVER, $_SESSION, $GLOBALS and $_ENV are NOT sources', () => {
  for (const global of ['_SERVER', '_SESSION', 'GLOBALS', '_ENV']) {
    assert.equal(detect(`<?php readfile($${global}["f"]); ?>`).length, 0,
      `$${global} must not be a source`);
  }
});

test('detector: file_get_contents php://input is a source, not a sink', () => {
  // The literal call on its own is a source with no sink
  // around it, so it produces no finding — and its taint
  // flows into a later sink.
  assert.equal(detect('<?php $d = file_get_contents("php://input"); ?>').length, 0);
  const findings = detect('<?php $d = file_get_contents("php://input"); readfile($d); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'readfile');
  assert.deepEqual(findings[0].evidence[0].chain, ['php://input', 'd']);
});

test('detector: file_get_contents with a tainted path IS a sink', () => {
  const findings = detect('<?php $c = file_get_contents($_GET["f"]); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'file_get_contents');
  assert.deepEqual(findings[0].evidence[0].chain, ['_GET']);
});

test('detector: an aliased file_get_contents php://input is a source, not a sink', () => {
  // The dual-role exclusion applies to aliased calls too:
  // without it the aliased-call rule (ANY argument) would
  // report the source call as a sink.
  assert.equal(detect('<?php use function file_get_contents as fgc; $d = fgc("php://input"); ?>').length, 0,
    'an aliased source call must not be reported as a sink');
  const findings = detect('<?php use function file_get_contents as fgc; $d = fgc("php://input"); readfile($d); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'readfile');
  assert.deepEqual(findings[0].evidence[0].chain, ['php://input', 'd']);
});

test('detector: file_get_contents filename: php://input (named keyword) is not a sink', () => {
  assert.equal(detect('<?php $d = file_get_contents(filename: "php://input"); ?>').length, 0,
    'the named-keyword spelling of the source form is excluded symmetrically');
});

test('detector: only argument 0 is judged', () => {
  assert.equal(detect('<?php file_put_contents("data.txt", $_GET["d"]); ?>').length, 0,
    'tainted data written to a fixed path is a different class');
  assert.equal(detect('<?php fopen("data.txt", $_GET["m"]); ?>').length, 0,
    'a tainted mode argument is not a path');
  assert.equal(detect('<?php file_put_contents($_GET["f"], "x"); ?>').length, 1);
  assert.equal(detect('<?php fopen($_GET["f"], "r"); ?>').length, 1);
});

test('detector: the named filename: keyword is judged', () => {
  const findings = detect('<?php fopen(filename: $_GET["f"], mode: "r"); ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['_GET']);
  assert.equal(detect('<?php readfile(filename: $_GET["f"]); ?>').length, 1);
  assert.equal(detect('<?php unlink(filename: $_GET["f"]); ?>').length, 1);
  assert.equal(detect('<?php file_get_contents(filename: $_GET["f"]); ?>').length, 1);
  assert.equal(detect('<?php file_put_contents(filename: $_GET["f"], data: "x"); ?>').length, 1);
});

test('detector: a named keyword other than filename: alone is not judged', () => {
  assert.equal(detect('<?php fopen(mode: "r"); ?>').length, 0,
    'no path argument is given at all');
  assert.equal(detect('<?php file_put_contents(data: $_GET["d"]); ?>').length, 0,
    'data: is the content, not the path');
});

test('detector: concatenation and interpolation in the path are flagged', () => {
  assert.equal(detect('<?php readfile("uploads/" . $_GET["f"]); ?>').length, 1);
  assert.equal(detect('<?php readfile("uploads/{$_GET[\'f\']}"); ?>').length, 1);
  assert.equal(detect('<?php unlink("/var/www/" . $_POST["f"]); ?>').length, 1);
});

test('detector: a constant path is clean', () => {
  assert.equal(detect('<?php readfile("uploads/x.jpg"); ?>').length, 0);
  assert.equal(detect('<?php $p = "uploads/x.jpg"; fopen($p, "r"); ?>').length, 0);
  assert.equal(detect('<?php unlink("/tmp/old.log"); ?>').length, 0);
});

test('detector: a tainted path flows through variables', () => {
  const findings = detect('<?php $f = $_GET["f"]; $p = "uploads/" . $f; readfile($p); ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['_GET', 'f', 'p']);
});

test('detector: a use function alias is flagged with ANY argument', () => {
  const findings = detect('<?php use function fopen as fo; fo($_GET["f"], "r"); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].kind, 'aliased-call');
  assert.equal(findings[0].evidence[0].sink, 'fopen');
  const cleanAlias = detect('<?php use function readfile as rf; $p = "uploads/x.jpg"; rf($p); ?>');
  assert.equal(cleanAlias.length, 1, 'an aliased sink reports with any argument');
  assert.equal(cleanAlias[0].evidence[0].kind, 'aliased-call');
  assert.equal(detect('<?php use function file_get_contents as fgc; fgc($_GET["f"]); ?>').length, 1,
    'an aliased file_get_contents with a tainted path is a sink');
});

test('detector: a literal constant via an alias is reported (ANY argument)', () => {
  // The alias rule reports with ANY argument, so a
  // literal-constant path through an alias is still a
  // finding — the predicate nulls a statically constant
  // judged value for aliased calls, so the guard model's
  // "a Constant is guarded" rule does not suppress it
  // (same rule as the file-upload and SQL-injection
  // detectors' aliased sinks in round 135).
  const findings = detect('<?php use function unlink as ul; ul("uploads/x.jpg"); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].kind, 'aliased-call');
});

test('detector: use function aliases resolve case-insensitively', () => {
  const upperCall = detect('<?php use function fopen as fo; FO($_GET["f"], "r"); ?>');
  assert.equal(upperCall.length, 1, 'an alias declared lower and called UPPER is the same binding');
  assert.equal(upperCall[0].evidence[0].kind, 'aliased-call');
  const upperDecl = detect('<?php use function FOPEN as FO; fo($_GET["f"], "r"); ?>');
  assert.equal(upperDecl.length, 1, 'an alias declared UPPER and called lower is the same binding');
  assert.equal(upperDecl[0].evidence[0].kind, 'aliased-call');
});

test('detector: a fully-qualified sink is flagged', () => {
  assert.equal(detect('<?php \\fopen($_GET["f"], "r"); ?>').length, 1);
  assert.equal(detect('<?php \\readfile($_GET["f"]); ?>').length, 1);
});

test('detector: a qualified (namespaced) sink is NOT a sink', () => {
  assert.equal(detect('<?php Foo\\fopen($_GET["f"], "r"); ?>').length, 0);
  assert.equal(detect('<?php Foo\\readfile($_GET["f"]); ?>').length, 0);
});

test('detector: sink names resolve case-insensitively', () => {
  assert.equal(detect('<?php FOPEN($_GET["f"], "r"); ?>').length, 1,
    'FOPEN is the same sink (round 133 analyzer fix)');
  assert.equal(detect('<?php ReadFile($_GET["f"]); ?>').length, 1);
  assert.equal(detect('<?php FILE_GET_CONTENTS($_GET["f"]); ?>').length, 1);
  assert.equal(detect('<?php Foo\\FOPEN($_GET["f"], "r"); ?>').length, 0,
    'a qualified name is still not a sink');
});

test('detector: basename does NOT cleanse', () => {
  assert.equal(detect('<?php readfile("uploads/" . basename($_GET["f"])); ?>').length, 1,
    'basename strips ../ but the filename itself stays attacker-chosen');
  assert.equal(detect('<?php $name = basename($_GET["f"]); readfile("uploads/" . $name); ?>').length, 1);
  assert.equal(detect('<?php unlink("uploads/" . basename($_POST["f"])); ?>').length, 1);
});

test('detector: realpath does NOT cleanse', () => {
  assert.equal(detect('<?php readfile(realpath($_GET["f"])); ?>').length, 1,
    'realpath canonicalizes but returns the attacker-influenced path');
  assert.equal(detect('<?php $p = realpath($_GET["f"]); fopen($p, "r"); ?>').length, 1);
});

test('detector: a realpath plus prefix check is still reported', () => {
  // The canonical secure pattern — canonicalize, then
  // verify the result stays under the base directory —
  // is a documented false-positive class: the analyzer
  // models no guard from a strpos prefix test, so the
  // check never reaches the sink.
  const findings = detect('<?php $p = realpath($_GET["f"]); if (strpos($p, "/var/www/") === 0) { readfile($p); } ?>');
  assert.equal(findings.length, 1,
    'a strpos prefix check contributes no guard in the analyzer model');
  assert.deepEqual(findings[0].evidence[0].chain, ['_GET', 'p']);
});

test('detector: scalar sanitizers cleanse', () => {
  assert.equal(detect('<?php readfile("uploads/" . intval($_GET["n"]) . ".txt"); ?>').length, 0);
  assert.equal(detect('<?php readfile(floatval($_GET["n"])); ?>').length, 0);
  assert.equal(detect('<?php unlink(boolval($_GET["b"])); ?>').length, 0);
  assert.equal(detect('<?php readfile((int) $_GET["n"]); ?>').length, 0);
  assert.equal(detect('<?php readfile((float) $_GET["n"]); ?>').length, 0);
  assert.equal(detect('<?php readfile((bool) $_GET["b"]); ?>').length, 0);
});

test('detector: (string) does NOT cleanse', () => {
  assert.equal(detect('<?php readfile((string) $_GET["f"]); ?>').length, 1,
    'a (string) cast returns the same attacker string');
});

test('detector: a strict in_array guard on the path cleans', () => {
  assert.equal(detect('<?php $p = $_GET["f"]; if (in_array($p, ["a.txt", "b.txt"], true)) { readfile($p); } ?>').length, 0);
});

test('detector: a non-strict in_array guard does NOT clean', () => {
  assert.equal(detect('<?php $p = $_GET["f"]; if (in_array($p, ["a.txt", "b.txt"])) { readfile($p); } ?>').length, 1,
    'a non-strict in_array proves nothing about the type');
});

test('detector: an array_key_exists guard on the path cleans', () => {
  assert.equal(detect('<?php $p = $_GET["f"]; if (array_key_exists($p, $allowed)) { readfile($p); } ?>').length, 0);
});

test('detector: an isset($allowed[$x]) guard on the path cleans', () => {
  assert.equal(detect('<?php $p = $_GET["f"]; if (isset($allowed[$p])) { unlink($p); } ?>').length, 0);
});

test('detector: an early-return guard shape is still reported', () => {
  assert.equal(detect('<?php $p = $_GET["f"]; if (!in_array($p, ["a.txt"], true)) exit; readfile($p); ?>').length, 1,
    'the early-return guard shape is not modeled by the analyzer (documented false-positive class)');
});

test('detector: inter-procedural flow through a helper', () => {
  const findings = detect('<?php function show($p) { readfile($p); } show($_GET["f"]); ?>');
  assert.equal(findings.length, 1);
  // The chain restarts at the callee's parameter (the
  // analyzer binds a tainted parameter with its own name
  // as the chain root) — the same shape the
  // command-execution suite pins as ['c'].
  assert.deepEqual(findings[0].evidence[0].chain, ['p']);
});

test('detector: a helper never called is analyzed with parameters as sources', () => {
  const findings = detect('<?php function show($p) { readfile($p); } ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['p']);
});

test('detector: a tainted path flows through a parameter', () => {
  const findings = detect('<?php function del($p) { unlink($p); } del($_POST["f"]); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'unlink');
});

test('detector: copy / rename / file / scandir are out of scope', () => {
  assert.equal(detect('<?php copy($_GET["a"], $_GET["b"]); ?>').length, 0);
  assert.equal(detect('<?php rename($_GET["a"], $_GET["b"]); ?>').length, 0);
  assert.equal(detect('<?php $lines = file($_GET["f"]); ?>').length, 0);
  assert.equal(detect('<?php $list = scandir($_GET["d"]); ?>').length, 0);
  assert.equal(detect('<?php $h = opendir($_GET["d"]); ?>').length, 0);
});

test('detector: a variable function call is not modeled', () => {
  assert.equal(detect('<?php $f = "readfile"; $f($_GET["f"]); ?>').length, 0);
});

test('detector: one finding per sink site', () => {
  const findings = detect('<?php readfile($_GET["a"]); unlink($_GET["b"]); ?>');
  assert.equal(findings.length, 2);
});

test('detector: findings are deterministic', () => {
  const source = '<?php readfile($_GET["f"]); ?>';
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
  const report = detector({ content: '<?php readfile($_GET["f"]); ?>', language: 'javascript', ...IDS });
  assert.equal(report.findings.length, 0);
  assert.equal(report.skipped, 1);
});

test('detector: unparseable PHP is skipped', () => {
  detectSkipped('<?php readfile( ; ?>');
});

test('detector: a batch record scans every result', () => {
  const report = detector({
    tool: 'batch-tool',
    results: [
      { content: '<?php readfile($_GET["f"]); ?>', language: 'php', ...IDS },
      { content: '<?php readfile("uploads/x.jpg"); ?>', language: 'php', ...IDS },
    ],
  });
  assert.equal(report.skipped, 0, report.errors.join('; '));
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].discovery_tool, 'batch-tool');
});

test('detector: braceless guard boundary (round 135 parser fix)', () => {
  // A sink INSIDE a braceless guarding `if` is guarded
  // (the consequent-branch guard applies to the single
  // statement); a sink AFTER it is not — the suite is
  // exactly one statement, so the guard must not leak
  // past it. The naive parseStatement implementation
  // would have swallowed the sink into the suite and
  // wrongly suppressed it (a false negative).
  assert.equal(detect('<?php $p = $_GET["f"]; if (in_array($p, ["a.txt"], true)) readfile($p); ?>').length, 0,
    'sink inside the braceless guarding if is guarded');
  assert.equal(detect('<?php $p = $_GET["f"]; if (in_array($p, ["a.txt"], true)) $y = 1; readfile($p); ?>').length, 1,
    'sink after the braceless guarding if is NOT guarded');
});
