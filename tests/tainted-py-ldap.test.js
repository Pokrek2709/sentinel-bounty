// Tests for the tainted-py-ldap detector
// (src/detection/tainted-py-ldap.js, round 144).
// Positive cases must produce exactly one finding per
// sink call site with CWE-90 and evidence carrying the
// sink, the kind, and a non-empty notes string.
// Negative cases must produce zero findings. The
// detector runs on the Python subset AST — it never
// reuses the JavaScript taint engine. Its sinks are
// methods on an LDAP connection object, resolved by
// the shared analyzer's method resolution (round 144):
// a call `obj.method(...)` is a sink only when `obj`
// is a bare name bound to a known connection
// constructor (`ldap3.Connection`, `ldap.initialize`).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detector = require('../src/detection/tainted-py-ldap.js');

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

test('detector: ldap3 Connection.search on input() is flagged (CWE-90)', () => {
  const findings = detect('import ldap3\n\nfilt = input()\nconn = ldap3.Connection("ldap://localhost")\nconn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 1);
  const finding = findings[0];
  assert.equal(finding.discovery_tool, 'tainted-py-ldap');
  assert.equal(finding.vulnerability_type, 'ldap injection');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cwe_id, 'CWE-90');
  assert.equal(finding.evidence[0].kind, 'tainted-arg');
  assert.equal(finding.evidence[0].sink, 'ldap3.Connection.search');
  assert.deepEqual(finding.evidence[0].chain, ['input', 'filt']);
  assert.match(finding.evidence[0].notes, /ldap3 Connection\.search/);
  assert.equal(typeof finding.finding_id, 'string');
  assert.match(finding.finding_id, /^tainted-py-ldap-[0-9a-f]{16}$/);
});

test('detector: ldap3 Connection.search on a function parameter is flagged (fallback)', () => {
  const findings = detect('import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'ldap3.Connection.search');
  assert.equal(findings[0].evidence[0].kind, 'tainted-arg');
});

test('detector: from ldap3 import Connection resolves', () => {
  const findings = detect('from ldap3 import Connection\n\ndef handle(filt):\n    conn = Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'ldap3.Connection.search');
  assert.equal(findings[0].evidence[0].kind, 'tainted-arg');
});

test('detector: import ldap3 as l3 resolves', () => {
  const findings = detect('import ldap3 as l3\n\ndef handle(filt):\n    conn = l3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'ldap3.Connection.search');
});

test('detector: ldap.initialize + search_s judges argument 2 (the filter), not argument 0/1', () => {
  const flagged = detect('import ldap\n\ndef handle(filt):\n    conn = ldap.initialize("ldap://localhost")\n    conn.search_s("dc=example,dc=com", 2, filt)\n');
  assert.equal(flagged.length, 1);
  assert.equal(flagged[0].evidence[0].sink, 'ldap.search_s');
  assert.equal(flagged[0].evidence[0].kind, 'tainted-arg');

  // sys.argv as the filter, at module level.
  const argv = detect('import ldap\n\nconn = ldap.initialize("ldap://localhost")\nconn.search_s("dc=example,dc=com", 2, sys.argv[1])\n');
  assert.equal(argv.length, 1);
  assert.equal(argv[0].evidence[0].sink, 'ldap.search_s');
  assert.deepEqual(argv[0].evidence[0].chain, ['sys.argv']);

  // A tainted base alone is not a tainted filter.
  const baseOnly = detect('import ldap\n\ndef handle(base):\n    conn = ldap.initialize("ldap://localhost")\n    conn.search_s(base, 2, "(uid=alice)")\n');
  assert.equal(baseOnly.length, 0, 'a tainted base is not a tainted filter');

  // A tainted scope alone is not a tainted filter.
  const scopeOnly = detect('import ldap\n\ndef handle(scope):\n    conn = ldap.initialize("ldap://localhost")\n    conn.search_s("dc=example,dc=com", scope, "(uid=alice)")\n');
  assert.equal(scopeOnly.length, 0, 'a tainted scope is not a tainted filter');
});

test('detector: from ldap import initialize resolves', () => {
  const findings = detect('from ldap import initialize\n\ndef handle(base, filt):\n    conn = initialize("ldap://localhost")\n    conn.search_s(base, 2, filt)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'ldap.search_s');
});

test('detector: python-ldap search / search_st / search_ext / search_ext_s judge argument 2', () => {
  const search = detect('import ldap\n\ndef handle(filt):\n    conn = ldap.initialize("ldap://localhost")\n    conn.search("dc=example,dc=com", 2, filt)\n');
  assert.equal(search.length, 1);
  assert.equal(search[0].evidence[0].sink, 'ldap.search');

  const rest = detect('import ldap\n\ndef handle(filt):\n    conn = ldap.initialize("ldap://localhost")\n    conn.search_st("dc=example,dc=com", 2, filt, 10)\n    conn.search_ext("dc=example,dc=com", 2, filt)\n    conn.search_ext_s("dc=example,dc=com", 2, filt)\n');
  assert.equal(rest.length, 3);
  const sinks = new Set(rest.map((f) => f.evidence[0].sink));
  assert.deepEqual([...sinks].sort(), ['ldap.search_ext', 'ldap.search_ext_s', 'ldap.search_st']);
});

test('detector: keyword arguments are judged (search_filter / filterstr / filter)', () => {
  const ldap3Keyword = detect('import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", search_filter=filt)\n');
  assert.equal(ldap3Keyword.length, 1);
  assert.equal(ldap3Keyword[0].evidence[0].sink, 'ldap3.Connection.search');

  const genericKeyword = detect('import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", filter=filt)\n');
  assert.equal(genericKeyword.length, 1);
  assert.equal(genericKeyword[0].evidence[0].sink, 'ldap3.Connection.search');

  const filterstr = detect('import ldap\n\ndef handle(filt):\n    conn = ldap.initialize("ldap://localhost")\n    conn.search_s("dc=example,dc=com", 2, filterstr=filt)\n');
  assert.equal(filterstr.length, 1);
  assert.equal(filterstr[0].evidence[0].sink, 'ldap.search_s');

  const filterOnSearchS = detect('import ldap\n\ndef handle(filt):\n    conn = ldap.initialize("ldap://localhost")\n    conn.search_s("dc=example,dc=com", 2, filter=filt)\n');
  assert.equal(filterOnSearchS.length, 1);
  assert.equal(filterOnSearchS[0].evidence[0].sink, 'ldap.search_s');
});

test('detector: a connection created at module level is visible inside functions', () => {
  const findings = detect('import ldap3\nconn = ldap3.Connection("ldap://localhost")\n\ndef handle(filt):\n    conn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'ldap3.Connection.search');
});

test('detector: an alias (c = conn) resolves to the same connection', () => {
  const findings = detect('import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    c = conn\n    c.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'ldap3.Connection.search');
  assert.equal(findings[0].evidence[0].kind, 'tainted-arg');
});

test('detector: a connection opened with `with ... as conn` resolves', () => {
  const findings = detect('import ldap3\n\ndef handle(filt):\n    with ldap3.Connection("ldap://localhost") as conn:\n        conn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'ldap3.Connection.search');
});

test('detector: Flask request attributes are sources', () => {
  const findings = detect('import ldap3\n\ndef handle():\n    filt = request.args["filt"]\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].evidence[0].chain, ['request', 'filt']);
});

test('detector: f-string interpolation and concatenation carry taint', () => {
  const fstring = detect('import ldap3\n\ndef handle(name):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", f"(uid={name})")\n');
  assert.equal(fstring.length, 1);
  assert.equal(fstring[0].evidence[0].sink, 'ldap3.Connection.search');

  const concat = detect('import ldap\n\ndef handle(name):\n    conn = ldap.initialize("ldap://localhost")\n    conn.search_s("dc=example,dc=com", 2, "(uid=" + name + ")")\n');
  assert.equal(concat.length, 1);
  assert.equal(concat[0].evidence[0].sink, 'ldap.search_s');
});

test('detector: taint flows inter-procedurally', () => {
  const findings = detect('import ldap3\n\ndef build(name):\n    return "(uid=" + name + ")"\n\ndef handle(user):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", build(user))\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].evidence[0].sink, 'ldap3.Connection.search');
});

test('detector: a constant filter is NOT flagged', () => {
  const ldap3Clean = detect('import ldap3\nconn = ldap3.Connection("ldap://localhost")\nconn.search("dc=example,dc=com", "(uid=alice)")\n');
  assert.equal(ldap3Clean.length, 0);

  const ldapClean = detect('import ldap\n\ndef handle():\n    conn = ldap.initialize("ldap://localhost")\n    conn.search_s("dc=example,dc=com", 2, "(uid=alice)")\n');
  assert.equal(ldapClean.length, 0);
});

test('detector: a bare search(...) with no connection binding is NOT a sink', () => {
  // The name is too generic to attribute without a
  // binding (the same rule the SSRF detector applies
  // to a bare `get` / `urlopen`).
  const searchFindings = detect('def handle(base, filt):\n    search(base, filt)\n');
  assert.equal(searchFindings.length, 0);

  const searchSFindings = detect('def handle(base, filt):\n    search_s(base, 2, filt)\n');
  assert.equal(searchSFindings.length, 0);
});

test('detector: a search method on a non-LDAP object is NOT a sink', () => {
  const param = detect('def handle(db, filt):\n    db.search("dc=example,dc=com", filt)\n');
  assert.equal(param.length, 0, 'a method on an unbound parameter is not a connection');

  const unknown = detect('def handle(filt):\n    other = get_thing()\n    other.search("dc=example,dc=com", filt)\n');
  assert.equal(unknown.length, 0, 'a method on an object from an unknown call is not a connection');
});

test('detector: a tainted base alone on ldap3 search is NOT flagged', () => {
  const findings = detect('import ldap3\n\ndef handle(base):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search(base, "(uid=alice)")\n');
  assert.equal(findings.length, 0, 'only the filter argument is judged');
});

test('detector: reassigning the name to a non-LDAP object clears the binding', () => {
  const findings = detect('import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn = get_other()\n    conn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 0, 'a name reused for a non-LDAP object does not resolve');
});

test('detector: a connection passed as a function parameter is out of scope (documented false negative)', () => {
  // No constructor call is in scope, so the analyzer
  // cannot know the parameter is an LDAP connection.
  const findings = detect('def handle(conn, filt):\n    conn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 0, 'a parameter connection has no resolvable binding');
});

test('detector: search_s / search_st / search_ext / search_ext_s on an ldap3 connection are NOT sinks', () => {
  // ldap3 defines only `search` on its connection —
  // the python-ldap methods do not exist on it.
  const findings = detect('import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search_s("dc=example,dc=com", 2, filt)\n    conn.search_st("dc=example,dc=com", 2, filt, 10)\n    conn.search_ext("dc=example,dc=com", 2, filt)\n    conn.search_ext_s("dc=example,dc=com", 2, filt)\n');
  assert.equal(findings.length, 0, 'python-ldap methods are not ldap3 methods');
});

test('detector: a chained constructor call is out of scope (documented false negative)', () => {
  // The receiver is a call, not a bare name bound to a
  // constructor, so the method does not resolve.
  const findings = detect('import ldap3\n\ndef handle(filt):\n    ldap3.Connection("ldap://localhost").search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 0, 'a chained constructor call has no bound name');
});

test('detector: a search method on an attribute receiver is out of scope (documented false negative)', () => {
  // Only a bare name is tracked as a connection
  // binding; `self.conn` is an attribute receiver.
  const findings = detect('import ldap3\n\ndef handle(self, filt):\n    self.conn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 0, 'an attribute receiver is not a tracked binding');
});

test('detector: non-search LDAP operations are NOT sinks', () => {
  const findings = detect('import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.bind()\n    conn.add("dc=example,dc=com", filt)\n    conn.modify("dc=example,dc=com", filt)\n    conn.delete("dc=example,dc=com")\n');
  assert.equal(findings.length, 0, 'bind / add / modify / delete are not search queries');
});

test('detector: scalar producers and LDAP filter escapers cleanse, str/json/decode do not', () => {
  const intClean = detect('import ldap3\n\ndef handle(n):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", int(n))\n');
  assert.equal(intClean.length, 0, 'int() produces a scalar, not an LDAP filter');

  const lenClean = detect('import ldap3\n\ndef handle(items):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", len(items))\n');
  assert.equal(lenClean.length, 0, 'len() produces a scalar, not an LDAP filter');

  const escapeLdap3 = detect('from ldap3.utils.conv import escape_filter_chars\nimport ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", escape_filter_chars(filt))\n');
  assert.equal(escapeLdap3.length, 0, 'ldap3 escape_filter_chars escapes the filter metacharacters');

  const escapeMember = detect('import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", ldap3.utils.conv.escape_filter_chars(filt))\n');
  assert.equal(escapeMember.length, 0, 'the member form of the ldap3 escaper also cleanses');

  const escapePythonLdap = detect('import ldap\n\ndef handle(filt):\n    conn = ldap.initialize("ldap://localhost")\n    conn.search_s("dc=example,dc=com", 2, ldap.filter.escape_filter_chars(filt))\n');
  assert.equal(escapePythonLdap.length, 0, 'ldap.filter.escape_filter_chars escapes the filter metacharacters');

  const strDirty = detect('import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", str(filt))\n');
  assert.equal(strDirty.length, 1, 'str() returns the same attacker string');

  const jsonDirty = detect('import json\nimport ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", json.loads(filt))\n');
  assert.equal(jsonDirty.length, 1, 'json.loads can return an attacker string');

  const decodeDirty = detect('import ldap3\n\ndef handle(blob):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", blob.decode())\n');
  assert.equal(decodeDirty.length, 1, '.decode() returns the attacker bytes as a string');
});

test('detector: os.environ is not a source', () => {
  const findings = detect('import os\nimport ldap3\n\nfilt = os.environ["FILT"]\nconn = ldap3.Connection("ldap://localhost")\nconn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 0);
});

test('detector: one finding per sink call site', () => {
  const findings = detect('import ldap3\nimport ldap\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", filt)\n    conn2 = ldap.initialize("ldap://localhost")\n    conn2.search_s("dc=example,dc=com", 2, filt)\n');
  assert.equal(findings.length, 2);
  const ids = new Set(findings.map((f) => f.finding_id));
  assert.equal(ids.size, 2, 'distinct sites get distinct ids');
  const sinks = new Set(findings.map((f) => f.evidence[0].sink));
  assert.deepEqual([...sinks].sort(), ['ldap.search_s', 'ldap3.Connection.search']);
});

test('detector: batch tool overrides discovery_tool', () => {
  const report = detector({
    tool: 'test-batch',
    results: [{ content: 'import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", filt)\n', language: 'python', ...IDS }],
  });
  assert.equal(report.skipped, 0);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].discovery_tool, 'test-batch');
});

test('detector: batch input scans each record', () => {
  const report = detector({
    results: [
      { content: 'import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", filt)\n', language: 'python', ...IDS },
      { content: 'import ldap3\nconn = ldap3.Connection("ldap://localhost")\nconn.search("dc=example,dc=com", "(uid=alice)")\n', language: 'python', ...IDS },
    ],
  });
  assert.equal(report.skipped, 0);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].evidence[0].sink, 'ldap3.Connection.search');
});

test('detector: non-Python language is skipped, empty content is skipped, unparsable content is skipped', () => {
  const wrongLang = detector({ content: 'conn.search(base, filt)\n', language: 'javascript', ...IDS });
  assert.equal(wrongLang.findings.length, 0);
  assert.equal(wrongLang.skipped, 1);

  const empty = detector({ content: '   ', language: 'python', ...IDS });
  assert.equal(empty.findings.length, 0);
  assert.equal(empty.skipped, 1);

  // A class definition fails the subset parser loudly.
  detectSkipped('class Foo:\n    pass\n');
});

test('detector: findings are deterministic', () => {
  const source = 'import ldap3\nimport ldap\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", filt)\n    conn2 = ldap.initialize("ldap://localhost")\n    conn2.search_s("dc=example,dc=com", 2, filt)\n';
  const first = detect(source);
  const second = detect(source);
  assert.deepEqual(
    first.map((f) => f.finding_id),
    second.map((f) => f.finding_id),
  );
  assert.equal(first.length, 2);
});

test('detector: a finding carries no literal value or source line', () => {
  const findings = detect('import ldap3\n\ndef handle(filt):\n    conn = ldap3.Connection("ldap://localhost")\n    conn.search("dc=example,dc=com", filt)\n');
  assert.equal(findings.length, 1);
  const serialized = JSON.stringify(findings[0]);
  assert.ok(!serialized.includes('(uid='), 'no literal filter text in the finding');
  assert.ok(!serialized.includes('conn.search('), 'no source line in the finding');
});

test('detector: non-object input throws DETECTOR_INVALID_INPUT', () => {
  assert.throws(() => detector(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detector('import ldap3\n'), /DETECTOR_INVALID_INPUT/);
});
