// Tests for the tainted-php-file-upload detector
// (src/detection/tainted-php-file-upload.js, round 135).
// Positive cases must produce exactly one finding per
// sink call site with CWE-434 and evidence carrying the
// sink, the kind, and a non-empty notes string.
// Negative cases must produce zero findings. The
// detector runs on the PHP subset AST — it never reuses
// the JavaScript taint engine or the Python analyzer.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detector = require('../src/detection/tainted-php-file-upload.js');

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

test('detector: move_uploaded_file flags a tainted destination (CWE-434)', () => {
  const findings = detect('<?php move_uploaded_file($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); ?>');
  assert.equal(findings.length, 1);
  const finding = findings[0];
  assert.equal(finding.discovery_tool, 'tainted-php-file-upload');
  assert.equal(finding.vulnerability_type, 'unrestricted file upload');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cwe_id, 'CWE-434');
  assert.equal(finding.title, 'Unrestricted file upload: tainted data reaches move_uploaded_file');
  assert.equal(finding.evidence[0].type, 'ast-call');
  assert.equal(finding.evidence[0].kind, 'tainted-arg');
  assert.equal(finding.evidence[0].sink, 'move_uploaded_file');
  assert.deepEqual(finding.evidence[0].chain, ['_FILES']);
  assert.match(finding.evidence[0].notes, /move_uploaded_file/);
  assert.equal(typeof finding.finding_id, 'string');
  assert.match(finding.finding_id, /^tainted-php-file-upload-[0-9a-f]{16}$/);
});

test('detector: all superglobals are sources', () => {
  for (const global of ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES']) {
    const findings = detect(`<?php move_uploaded_file($tmp, $${global}["n"]); ?>`);
    assert.equal(findings.length, 1, `$${global} should be a source`);
    assert.deepEqual(findings[0].evidence[0].chain, [global]);
  }
});

test('detector: $_SERVER, $_SESSION, $GLOBALS and $_ENV are NOT sources', () => {
  for (const global of ['_SERVER', '_SESSION', 'GLOBALS', '_ENV']) {
    assert.equal(detect(`<?php move_uploaded_file($tmp, $${global}["n"]); ?>`).length, 0,
      `$${global} must not be a source`);
  }
});

test('detector: file_get_contents php://input is a source', () => {
  const findings = detect('<?php $d = file_get_contents("php://input"); move_uploaded_file($tmp, "uploads/" . $d); ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['php://input', 'd']);
});

test('detector: only argument 1 is judged', () => {
  assert.equal(detect('<?php move_uploaded_file($_FILES["f"]["tmp_name"], "uploads/x.jpg"); ?>').length, 0,
    'a tainted argument 0 (the tmp_name) is not a destination');
  assert.equal(detect('<?php move_uploaded_file($tmp, $_FILES["f"]["name"]); ?>').length, 1);
});

test('detector: the named to: keyword is judged', () => {
  const findings = detect('<?php move_uploaded_file(from: $_FILES["f"]["tmp_name"], to: $_FILES["f"]["name"]); ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['_FILES']);
  assert.equal(detect('<?php move_uploaded_file($_FILES["f"]["tmp_name"], to: $_GET["n"]); ?>').length, 1,
    'a positional argument 0 plus a named to: still judges to:');
});

test('detector: a named from: alone is not judged', () => {
  assert.equal(detect('<?php move_uploaded_file(from: $_FILES["f"]["tmp_name"]); ?>').length, 0,
    'from: is the tmp_name, not the destination');
});

test('detector: concatenation and interpolation in the destination are flagged', () => {
  assert.equal(detect('<?php move_uploaded_file($tmp, "uploads/" . $_FILES["f"]["name"]); ?>').length, 1);
  assert.equal(detect('<?php move_uploaded_file($tmp, "uploads/{$_FILES[\'f\'][\'name\']}"); ?>').length, 1);
});

test('detector: a constant destination is clean', () => {
  assert.equal(detect('<?php move_uploaded_file($tmp, "uploads/x.jpg"); ?>').length, 0);
  assert.equal(detect('<?php $d = "uploads/x.jpg"; move_uploaded_file($tmp, $d); ?>').length, 0);
});

test('detector: a tainted destination flows through variables', () => {
  const findings = detect('<?php $name = $_FILES["f"]["name"]; $dest = "uploads/" . $name; move_uploaded_file($tmp, $dest); ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['_FILES', 'name', 'dest']);
});

test('detector: a use function alias is flagged with ANY argument', () => {
  const findings = detect('<?php use function move_uploaded_file as muf; muf($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].kind, 'aliased-call');
  assert.equal(findings[0].evidence[0].sink, 'move_uploaded_file');
  const cleanAlias = detect('<?php use function move_uploaded_file as muf; $dest = "uploads/x.jpg"; muf($tmp, $dest); ?>');
  assert.equal(cleanAlias.length, 1, 'an aliased sink reports with any argument');
  assert.equal(cleanAlias[0].evidence[0].kind, 'aliased-call');
});

test('detector: a literal constant via an alias is reported (ANY argument)', () => {
  // The alias rule reports with ANY argument, so a
  // literal-constant destination through an alias is
  // still a finding — the predicate nulls a statically
  // constant judged value for aliased calls, so the
  // guard model's "a Constant is guarded" rule does
  // not suppress it (same rule as the SQL-injection
  // detector's aliased procedural sinks in this round).
  const findings = detect('<?php use function move_uploaded_file as muf; muf($tmp, "uploads/x.jpg"); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].kind, 'aliased-call');
});

test('detector: use function aliases resolve case-insensitively', () => {
  const upperCall = detect('<?php use function move_uploaded_file as muf; MUF($tmp, $_FILES["f"]["name"]); ?>');
  assert.equal(upperCall.length, 1, 'an alias declared lower and called UPPER is the same binding');
  assert.equal(upperCall[0].evidence[0].kind, 'aliased-call');
  const upperDecl = detect('<?php use function MOVE_UPLOADED_FILE as MUF; muf($tmp, $_FILES["f"]["name"]); ?>');
  assert.equal(upperDecl.length, 1, 'an alias declared UPPER and called lower is the same binding');
  assert.equal(upperDecl[0].evidence[0].kind, 'aliased-call');
});

test('detector: a fully-qualified sink is flagged', () => {
  assert.equal(detect('<?php \\move_uploaded_file($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); ?>').length, 1);
});

test('detector: a qualified (namespaced) sink is NOT a sink', () => {
  assert.equal(detect('<?php Foo\\move_uploaded_file($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); ?>').length, 0);
});

test('detector: sink names resolve case-insensitively', () => {
  assert.equal(detect('<?php MOVE_UPLOADED_FILE($tmp, $_FILES["f"]["name"]); ?>').length, 1,
    'MOVE_UPLOADED_FILE is the same sink (round 133 analyzer fix)');
  assert.equal(detect('<?php Move_Uploaded_File($tmp, $_GET["n"]); ?>').length, 1);
  assert.equal(detect('<?php Foo\\MOVE_UPLOADED_FILE($tmp, $_FILES["f"]["name"]); ?>').length, 0,
    'a qualified name is still not a sink');
});

test('detector: basename does NOT cleanse', () => {
  assert.equal(detect('<?php move_uploaded_file($tmp, "uploads/" . basename($_FILES["f"]["name"])); ?>').length, 1,
    'basename strips directories but the attacker extension survives');
  assert.equal(detect('<?php $name = basename($_FILES["f"]["name"]); move_uploaded_file($tmp, "uploads/" . $name); ?>').length, 1);
});

test('detector: scalar sanitizers cleanse', () => {
  assert.equal(detect('<?php move_uploaded_file($tmp, "uploads/" . intval($_GET["n"]) . ".jpg"); ?>').length, 0);
  assert.equal(detect('<?php move_uploaded_file($tmp, floatval($_GET["n"])); ?>').length, 0);
  assert.equal(detect('<?php move_uploaded_file($tmp, boolval($_GET["b"])); ?>').length, 0);
  assert.equal(detect('<?php move_uploaded_file($tmp, (int) $_GET["n"]); ?>').length, 0);
  assert.equal(detect('<?php move_uploaded_file($tmp, (float) $_GET["n"]); ?>').length, 0);
  assert.equal(detect('<?php move_uploaded_file($tmp, (bool) $_GET["b"]); ?>').length, 0);
});

test('detector: (string) does NOT cleanse', () => {
  assert.equal(detect('<?php move_uploaded_file($tmp, (string) $_FILES["f"]["name"]); ?>').length, 1,
    'a (string) cast returns the same attacker string');
});

test('detector: pathinfo extension does NOT cleanse', () => {
  assert.equal(detect('<?php $ext = pathinfo($_FILES["f"]["name"], PATHINFO_EXTENSION); move_uploaded_file($tmp, "uploads/x." . $ext); ?>').length, 1,
    'the extension itself is attacker input');
});

test('detector: a strict in_array guard on the destination cleans', () => {
  assert.equal(detect('<?php $dest = $_FILES["f"]["name"]; if (in_array($dest, ["a.jpg", "b.png"], true)) { move_uploaded_file($tmp, "uploads/" . $dest); } ?>').length, 0);
});

test('detector: a non-strict in_array guard does NOT clean', () => {
  assert.equal(detect('<?php $dest = $_FILES["f"]["name"]; if (in_array($dest, ["a.jpg", "b.png"])) { move_uploaded_file($tmp, "uploads/" . $dest); } ?>').length, 1,
    'a non-strict in_array proves nothing about the type');
});

test('detector: an array_key_exists guard on the destination cleans', () => {
  assert.equal(detect('<?php $dest = $_GET["n"]; if (array_key_exists($dest, $allowed)) { move_uploaded_file($tmp, "uploads/" . $dest); } ?>').length, 0);
});

test('detector: an isset($allowed[$x]) guard on the destination cleans', () => {
  assert.equal(detect('<?php $dest = $_GET["n"]; if (isset($allowed[$dest])) { move_uploaded_file($tmp, "uploads/" . $dest); } ?>').length, 0);
});

test('detector: an early-return guard shape is still reported', () => {
  assert.equal(detect('<?php $dest = $_FILES["f"]["name"]; if (!in_array($dest, ["a.jpg"], true)) exit; move_uploaded_file($tmp, "uploads/" . $dest); ?>').length, 1,
    'the early-return guard shape is not modeled by the analyzer (documented false-positive class)');
});

test('detector: an extension check on a derived variable is still reported', () => {
  const findings = detect('<?php $ext = pathinfo($_FILES["f"]["name"], PATHINFO_EXTENSION); if (!in_array($ext, ["jpg", "png"], true)) exit; move_uploaded_file($tmp, "uploads/" . uniqid() . "." . $ext); ?>');
  assert.equal(findings.length, 1,
    'the guard model only guards the variable whose name is checked, and the early-return shape is not modeled — documented false-positive class');
  assert.deepEqual(findings[0].evidence[0].chain, ['_FILES', 'ext']);
});

test('detector: inter-procedural flow through a helper', () => {
  const findings = detect('<?php function save($dest) { move_uploaded_file($_FILES["f"]["tmp_name"], $dest); } save($_FILES["f"]["name"]); ?>');
  assert.equal(findings.length, 1);
  // The chain restarts at the callee's parameter (the
  // analyzer binds a tainted parameter with its own name
  // as the chain root) — the same shape the
  // command-execution suite pins as ['c'].
  assert.deepEqual(findings[0].evidence[0].chain, ['dest']);
});

test('detector: a helper never called is analyzed with parameters as sources', () => {
  const findings = detect('<?php function save($dest) { move_uploaded_file($_FILES["f"]["tmp_name"], $dest); } ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['dest']);
});

test('detector: copy / rename with a tmp_name are out of scope', () => {
  assert.equal(detect('<?php copy($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); ?>').length, 0);
  assert.equal(detect('<?php rename($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]); ?>').length, 0);
});

test('detector: a variable function call is not modeled', () => {
  assert.equal(detect('<?php $f = "move_uploaded_file"; $f($tmp, $_FILES["f"]["name"]); ?>').length, 0);
});

test('detector: one finding per sink site', () => {
  const findings = detect('<?php move_uploaded_file($tmp, $_FILES["f"]["name"]); move_uploaded_file($tmp, $_GET["n"]); ?>');
  assert.equal(findings.length, 2);
});

test('detector: findings are deterministic', () => {
  const source = '<?php move_uploaded_file($tmp, $_FILES["f"]["name"]); ?>';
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
  const report = detector({ content: '<?php move_uploaded_file($tmp, $_FILES["f"]["name"]); ?>', language: 'javascript', ...IDS });
  assert.equal(report.findings.length, 0);
  assert.equal(report.skipped, 1);
});

test('detector: unparseable PHP is skipped', () => {
  detectSkipped('<?php move_uploaded_file( ; ?>');
});

test('detector: a batch record scans every result', () => {
  const report = detector({
    tool: 'batch-tool',
    results: [
      { content: '<?php move_uploaded_file($tmp, $_FILES["f"]["name"]); ?>', language: 'php', ...IDS },
      { content: '<?php move_uploaded_file($tmp, "uploads/x.jpg"); ?>', language: 'php', ...IDS },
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
  assert.equal(detect('<?php $dest = $_FILES["f"]["name"]; if (in_array($dest, ["a.jpg"], true)) move_uploaded_file($tmp, "uploads/" . $dest); ?>').length, 0,
    'sink inside the braceless guarding if is guarded');
  assert.equal(detect('<?php $dest = $_FILES["f"]["name"]; if (in_array($dest, ["a.jpg"], true)) $y = 1; move_uploaded_file($tmp, "uploads/" . $dest); ?>').length, 1,
    'sink after the braceless guarding if is NOT guarded');
});
