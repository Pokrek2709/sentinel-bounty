// Tests for the tainted-php-sql-injection detector
// (src/detection/tainted-php-sql-injection.js, round 135).
// Positive cases must produce exactly one finding per
// sink call site with CWE-89 and evidence carrying the
// sink, the kind, and a non-empty notes string.
// Negative cases must produce zero findings. The
// detector runs on the PHP subset AST — it never reuses
// the JavaScript taint engine or the Python analyzer.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detector = require('../src/detection/tainted-php-sql-injection.js');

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

test('detector: method receivers x methods flag $_GET (CWE-89)', () => {
  const cases = [
    ['$mysqli', 'query', 'mysqli.query'],
    ['$pdo', 'query', 'pdo.query'],
    ['$db', 'query', 'db.query'],
    ['$conn', 'exec', 'conn.exec'],
    ['$pdo', 'prepare', 'pdo.prepare'],
    ['$mysqli', 'multi_query', 'mysqli.multi_query'],
    ['$db', 'real_query', 'db.real_query'],
  ];
  for (const [receiver, method, sink] of cases) {
    const findings = detect(`<?php $r = ${receiver}->${method}($_GET["q"]); ?>`);
    assert.equal(findings.length, 1, `${receiver}->${method} should flag tainted input`);
    const finding = findings[0];
    assert.equal(finding.discovery_tool, 'tainted-php-sql-injection');
    assert.equal(finding.vulnerability_type, 'sql injection');
    assert.equal(finding.severity, 'high');
    assert.equal(finding.cwe_id, 'CWE-89');
    assert.equal(finding.evidence[0].type, 'ast-call');
    assert.equal(finding.evidence[0].kind, 'tainted-arg');
    assert.equal(finding.evidence[0].sink, sink);
    assert.deepEqual(finding.evidence[0].chain, ['_GET']);
    assert.match(finding.evidence[0].notes, new RegExp(sink.replace('.', '\\.')));
    assert.equal(typeof finding.finding_id, 'string');
    assert.match(finding.finding_id, /^tainted-php-sql-injection-[0-9a-f]{16}$/);
  }
});

test('detector: $this->db->query and $this->pdo->prepare flag tainted input', () => {
  const findings = detect('<?php $r = $this->db->query($_GET["q"]); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'db.query');
  assert.deepEqual(findings[0].evidence[0].chain, ['_GET']);
  const prepared = detect('<?php $s = $this->pdo->prepare($_GET["q"]); ?>');
  assert.equal(prepared.length, 1);
  assert.equal(prepared[0].evidence[0].sink, 'pdo.prepare');
});

test('detector: receivers outside the set are not sinks', () => {
  assert.equal(detect('<?php $r = $cache->query($_GET["q"]); ?>').length, 0,
    '$cache is not a database handle');
  assert.equal(detect('<?php $r = $search->query($_GET["q"]); ?>').length, 0,
    '$search is not a database handle');
  assert.equal(detect('<?php $r = $stmt->query($_GET["q"]); ?>').length, 0,
    '$stmt is not a database handle');
});

test('detector: a static DB::query call is not a sink', () => {
  assert.equal(detect('<?php $r = DB::query($_GET["q"]); ?>').length, 0);
  assert.equal(detect('<?php $r = Mysqli::query($_GET["q"]); ?>').length, 0);
});

test('detector: $stmt->execute and $db->execute are not sinks', () => {
  assert.equal(detect('<?php $stmt->execute([$_GET["id"]]); ?>').length, 0,
    'execute takes bound parameters, not SQL text');
  assert.equal(detect('<?php $db->execute($_GET["q"]); ?>').length, 0,
    'execute is not in the method sink set');
});

test('detector: mysqli_query judges argument 1 only', () => {
  const findings = detect('<?php $r = mysqli_query($conn, $_GET["q"]); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'mysqli_query');
  assert.deepEqual(findings[0].evidence[0].chain, ['_GET']);
  assert.equal(detect('<?php $r = mysqli_query($_GET["q"], $conn); ?>').length, 0,
    'argument 0 is the connection, not the query');
});

test('detector: mysqli_multi_query / mysqli_prepare / mysqli_real_query judge argument 1', () => {
  for (const sink of ['mysqli_multi_query', 'mysqli_prepare', 'mysqli_real_query']) {
    const findings = detect(`<?php $r = ${sink}($conn, $_GET["q"]); ?>`);
    assert.equal(findings.length, 1, `${sink} should flag a tainted argument 1`);
    assert.equal(findings[0].evidence[0].sink, sink);
  }
  assert.equal(detect('<?php $r = mysqli_prepare($_GET["q"], $conn); ?>').length, 0,
    'a tainted argument 0 is the connection, not the query');
});

test('detector: mysql_query / mysql_unbuffered_query judge argument 0', () => {
  for (const sink of ['mysql_query', 'mysql_unbuffered_query']) {
    const findings = detect(`<?php $r = ${sink}($_GET["q"]); ?>`);
    assert.equal(findings.length, 1, `${sink} should flag a tainted argument 0`);
    assert.equal(findings[0].evidence[0].sink, sink);
  }
  assert.equal(detect('<?php $r = mysql_query("SELECT 1", $_GET["q"]); ?>').length, 0,
    'a tainted argument 1 is not the query');
});

test('detector: mysql_db_query judges argument 1', () => {
  const findings = detect('<?php $r = mysql_db_query("mydb", $_GET["q"]); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'mysql_db_query');
  assert.equal(detect('<?php $r = mysql_db_query($_GET["q"], "SELECT 1"); ?>').length, 0,
    'argument 0 is the database name, not the query');
});

test('detector: the named query: keyword is judged (procedural)', () => {
  const findings = detect('<?php $r = mysqli_query(connection: $conn, query: $_GET["q"]); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'mysqli_query');
  assert.deepEqual(findings[0].evidence[0].chain, ['_GET']);
  assert.equal(detect('<?php $r = mysql_query(query: $_GET["q"]); ?>').length, 1,
    'mysql_query falls back to the query: keyword too');
});

test('detector: prepare with a tainted query flags', () => {
  const findings = detect('<?php $s = $pdo->prepare($_GET["q"]); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'pdo.prepare');
  const proc = detect('<?php $s = mysqli_prepare($conn, $_GET["q"]); ?>');
  assert.equal(proc.length, 1);
  assert.equal(proc[0].evidence[0].sink, 'mysqli_prepare');
});

test('detector: prepare with a constant query and placeholders is clean', () => {
  assert.equal(detect('<?php $s = $pdo->prepare("SELECT * FROM users WHERE id = ?"); ?>').length, 0);
  assert.equal(detect('<?php $s = mysqli_prepare($conn, "SELECT * FROM users WHERE id = ?"); ?>').length, 0);
});

test('detector: prepare with tainted interpolation flags', () => {
  assert.equal(detect('<?php $s = $pdo->prepare("SELECT * FROM {$_GET["t"]}"); ?>').length, 1);
  assert.equal(detect('<?php $s = $pdo->prepare("SELECT * FROM " . $_GET["t"]); ?>').length, 1);
});

test('detector: a parameterized query with a tainted second argument is clean', () => {
  assert.equal(detect('<?php $r = $db->query("SELECT * FROM users WHERE id = ?", [$_GET["id"]]); ?>').length, 0,
    'only argument 0 is judged; the parameter vector is bound data, not SQL text');
  assert.equal(detect('<?php $r = mysqli_query($conn, "SELECT * FROM users WHERE id = ?", $_GET["id"]); ?>').length, 0,
    'a tainted argument after the constant query is not judged');
});

test('detector: all superglobals are sources', () => {
  for (const global of ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES']) {
    const findings = detect(`<?php $r = $db->query($${global}["q"]); ?>`);
    assert.equal(findings.length, 1, `$${global} should be a source`);
    assert.deepEqual(findings[0].evidence[0].chain, [global]);
  }
});

test('detector: $_SERVER, $_SESSION, $GLOBALS and $_ENV are NOT sources', () => {
  for (const global of ['_SERVER', '_SESSION', 'GLOBALS', '_ENV']) {
    assert.equal(detect(`<?php $r = $db->query($${global}["q"]); ?>`).length, 0,
      `$${global} must not be a source`);
  }
});

test('detector: file_get_contents php://input is a source', () => {
  const findings = detect('<?php $d = file_get_contents("php://input"); $r = $db->query($d); ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['php://input', 'd']);
});

test('detector: a use function alias is flagged with ANY argument', () => {
  const findings = detect('<?php use function mysqli_query as mq; $r = mq($conn, $_GET["q"]); ?>');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].kind, 'aliased-call');
  assert.equal(findings[0].evidence[0].sink, 'mysqli_query');
  const cleanAlias = detect('<?php use function mysqli_query as mq; $r = mq($conn, "SELECT 1"); ?>');
  assert.equal(cleanAlias.length, 1, 'an aliased sink reports with any argument');
  assert.equal(cleanAlias[0].evidence[0].kind, 'aliased-call');
  const oneArg = detect('<?php use function mysqli_query as mq; $r = mq("SELECT 1"); ?>');
  assert.equal(oneArg.length, 1, 'an aliased sink reports even without the judged argument');
  assert.equal(oneArg[0].evidence[0].kind, 'aliased-call');
});

test('detector: use function aliases resolve case-insensitively', () => {
  const upperCall = detect('<?php use function mysqli_query as mq; $r = MQ($conn, $_GET["q"]); ?>');
  assert.equal(upperCall.length, 1, 'an alias declared lower and called UPPER is the same binding');
  assert.equal(upperCall[0].evidence[0].kind, 'aliased-call');
  const upperDecl = detect('<?php use function MYSQLI_QUERY as MQ; $r = mq($conn, $_GET["q"]); ?>');
  assert.equal(upperDecl.length, 1, 'an alias declared UPPER and called lower is the same binding');
  assert.equal(upperDecl[0].evidence[0].kind, 'aliased-call');
});

test('detector: a fully-qualified procedural sink is flagged', () => {
  assert.equal(detect('<?php $r = \\mysqli_query($conn, $_GET["q"]); ?>').length, 1);
  assert.equal(detect('<?php $r = \\mysql_query($_GET["q"]); ?>').length, 1);
});

test('detector: a qualified (namespaced) procedural sink is NOT a sink', () => {
  assert.equal(detect('<?php $r = Foo\\mysqli_query($conn, $_GET["q"]); ?>').length, 0);
  assert.equal(detect('<?php $r = Foo\\mysql_query($_GET["q"]); ?>').length, 0);
});

test('detector: procedural sink names resolve case-insensitively', () => {
  assert.equal(detect('<?php $r = MYSQLI_QUERY($conn, $_GET["q"]); ?>').length, 1,
    'MYSQLI_QUERY is the same sink (round 133 analyzer fix)');
  assert.equal(detect('<?php $r = Mysql_Query($_GET["q"]); ?>').length, 1);
  assert.equal(detect('<?php $r = Foo\\MYSQLI_QUERY($conn, $_GET["q"]); ?>').length, 0,
    'a qualified name is still not a sink');
});

test('detector: scalar sanitizers cleanse', () => {
  assert.equal(detect('<?php $r = $db->query(intval($_GET["n"])); ?>').length, 0);
  assert.equal(detect('<?php $r = $db->query(floatval($_GET["n"])); ?>').length, 0);
  assert.equal(detect('<?php $r = $db->query(boolval($_GET["b"])); ?>').length, 0);
  assert.equal(detect('<?php $r = $db->query((int) $_GET["n"]); ?>').length, 0);
  assert.equal(detect('<?php $r = $db->query((float) $_GET["n"]); ?>').length, 0);
  assert.equal(detect('<?php $r = $db->query((bool) $_GET["b"]); ?>').length, 0);
});

test('detector: mysqli_real_escape_string / PDO::quote / addslashes do NOT cleanse', () => {
  assert.equal(detect('<?php $r = $db->query(mysqli_real_escape_string($conn, $_GET["q"])); ?>').length, 1,
    'escaping is context- and charset-dependent, not a sanitizer');
  assert.equal(detect('<?php $r = $db->query($pdo->quote($_GET["q"])); ?>').length, 1,
    'PDO::quote escapes, it does not parameterize');
  assert.equal(detect('<?php $r = $db->query(addslashes($_GET["q"])); ?>').length, 1,
    'addslashes escapes quotes, not SQL structure');
});

test('detector: (string) does NOT cleanse', () => {
  assert.equal(detect('<?php $r = $db->query((string) $_GET["q"]); ?>').length, 1,
    'a (string) cast returns the same attacker string');
});

test('detector: a strict in_array guard cleanses an interpolated identifier', () => {
  const findings = detect('<?php $table = $_GET["t"]; if (in_array($table, $allowed, true)) { $r = $db->query("SELECT * FROM $table"); } ?>');
  assert.equal(findings.length, 0,
    'a strict allow-list check guards the identifier in the consequent branch');
  assert.equal(detect('<?php $table = $_GET["t"]; if (array_key_exists($table, $allowed)) { $r = $db->query("SELECT * FROM $table"); } ?>').length, 0);
  assert.equal(detect('<?php $table = $_GET["t"]; if (isset($allowed[$table])) { $r = $db->query("SELECT * FROM $table"); } ?>').length, 0);
});

test('detector: a non-strict in_array guard does NOT cleanse', () => {
  assert.equal(detect('<?php $table = $_GET["t"]; if (in_array($table, $allowed)) { $r = $db->query("SELECT * FROM $table"); } ?>').length, 1,
    'a non-strict in_array proves nothing about the type');
  assert.equal(detect('<?php $table = $_GET["t"]; if (in_array($table, $allowed, false)) { $r = $db->query("SELECT * FROM $table"); } ?>').length, 1,
    'an explicit false strict flag is still non-strict');
});

test('detector: concatenation and interpolation are flagged', () => {
  assert.equal(detect('<?php $r = $db->query("SELECT * FROM users WHERE name = \'" . $_GET["n"] . "\'"); ?>').length, 1);
  assert.equal(detect('<?php $r = $db->query("SELECT * FROM users WHERE name = \'{$_GET["n"]}\'"); ?>').length, 1);
  assert.equal(detect('<?php $r = mysqli_query($conn, "SELECT * FROM " . $_GET["t"]); ?>').length, 1);
});

test('detector: a constant query is clean', () => {
  assert.equal(detect('<?php $r = $db->query("SELECT * FROM users"); ?>').length, 0);
  assert.equal(detect('<?php $q = "SELECT 1"; $r = mysqli_query($conn, $q); ?>').length, 0);
});

test('detector: inter-procedural flow through a helper', () => {
  const findings = detect('<?php function run($q) { $db->query($q); } $r = run($_GET["q"]); ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['q']);
  assert.equal(findings[0].evidence[0].sink, 'db.query');
});

test('detector: a helper never called is analyzed with parameters as sources', () => {
  const findings = detect('<?php function run($q) { $db->query($q); } ?>');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['q']);
});

test('detector: a variable function call is not modeled', () => {
  assert.equal(detect('<?php $f = "mysqli_query"; $r = $f($conn, $_GET["q"]); ?>').length, 0);
  assert.equal(detect('<?php $f = $db->query; $r = $f($_GET["q"]); ?>').length, 0);
});

test('detector: one finding per sink site', () => {
  const findings = detect('<?php $a = $db->query($_GET["a"]); $b = mysqli_query($conn, $_GET["b"]); ?>');
  assert.equal(findings.length, 2);
});

test('detector: findings are deterministic', () => {
  const source = '<?php $r = $db->query($_GET["q"]); ?>';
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
  const report = detector({ content: '<?php $r = $db->query($_GET["q"]); ?>', language: 'javascript', ...IDS });
  assert.equal(report.findings.length, 0);
  assert.equal(report.skipped, 1);
});

test('detector: unparseable PHP is skipped', () => {
  detectSkipped('<?php $r = $db->query( ; ?>');
});

test('detector: a batch record scans every result', () => {
  const report = detector({
    tool: 'batch-tool',
    results: [
      { content: '<?php $r = $db->query($_GET["a"]); ?>', language: 'php', ...IDS },
      { content: '<?php $r = $db->query("SELECT 1"); ?>', language: 'php', ...IDS },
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
  assert.equal(detect('<?php $x = $_GET["x"]; if (in_array($x, $allowed, true)) $db->query("SELECT * FROM t WHERE id = " . $x); ?>').length, 0,
    'sink inside the braceless guarding if is guarded');
  assert.equal(detect('<?php $x = $_GET["x"]; if (in_array($x, $allowed, true)) $y = 1; $db->query("SELECT * FROM t WHERE id = " . $x); ?>').length, 1,
    'sink after the braceless guarding if is NOT guarded');
});
