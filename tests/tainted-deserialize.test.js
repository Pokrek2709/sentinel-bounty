// Tests for the sixth real detector (Phase 5, round 95):
// tainted-deserialize — the first parser-based detector.
// Positive cases prove the taint engine sees what the regex
// detector cannot (tainted arguments, aliased calls);
// negative cases prove the parser refuses what the regex
// detector would wrongly match (comments, strings) and what
// is genuinely safe (literals, JSON.parse, safeLoad).
// Structural cases pin the envelope (batch, skipped, caps,
// determinism, no literal leakage).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { getDetector } = require('../src/detection/detector');
const detect = require('../src/detection/tainted-deserialize');
const { parseJavaScript, JSParseError } = require('../src/detection/js-parser');

const IDS = { session_id: 's1', target_id: 't1', asset_id: 'a1' };

function run(content, defaults = {}) {
  return detect({ content, ...IDS }, defaults);
}

function runRecord(record, defaults = {}) {
  return detect({ ...IDS, ...record }, defaults);
}

// ---------------------------------------------------------------- parser

test('parser: parses the subset the detector relies on', () => {
  const sources = [
    'function parse(d) { return yaml.load(d); }',
    'const l = yaml.load; l(x);',
    'const { load } = yaml; load(data);',
    'class H { handle(req) { return yaml.load(req.body); } }',
    'const f = async (req) => yaml.load(req.query);',
    'for (const item of items) { yaml.load(item); }',
    'try { yaml.load(x); } catch (e) { console.log(e); } finally { done(); }',
    'switch (x) { case 1: yaml.load(a); break; default: yaml.load(b); }',
    'const v = ok ? yaml.load(a) : null;',
    'const r = yaml?.load(x); const y = a?.b?.c;',
    'const re = /yaml\\.load\\(/g; const ok = re.test(s);',
    'import { load } from "js-yaml"; export const f = (d) => load(d); export default f;',
    'const a = [...xs, y]; f(...args);',
    'const m = `hi ${name} bye`;',
  ];
  for (const source of sources) {
    assert.doesNotThrow(() => parseJavaScript(source), `should parse: ${source}`);
  }
});

test('parser: rejects malformed input with a positioned JSParseError', () => {
  for (const source of ['const x = ;', 'function f( {', 'const a = [1, 2;', 'if (x) { yaml.load(x); ']) {
    assert.throws(() => parseJavaScript(source), (error) => {
      assert.ok(error instanceof JSParseError, 'must be a JSParseError');
      assert.ok(Number.isInteger(error.line) && error.line >= 1, 'must carry a line');
      assert.ok(Number.isInteger(error.column) && error.column >= 1, 'must carry a column');
      return true;
    }, `should reject: ${source}`);
  }
});

test('parser: template interpolation positions shift to the interpolation', () => {
  const program = parseJavaScript('function h(d) {\n  const s = `a${yaml.load(d)}b`;\n}');
  const fn = program.body[0];
  const decl = fn.body.body[0];
  const call = decl.declarations[0].init.expressions[0];
  assert.equal(call.type, 'CallExpression');
  assert.equal(call.line, 2);
  assert.equal(call.column, 17);
});

// ------------------------------------------------------- positive cases

test('detector: direct sink call with a tainted parameter argument', () => {
  const result = run('function parse(d) { return yaml.load(d); }');
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.vulnerability_type, 'insecure deserialization');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cwe_id, 'CWE-502');
  assert.equal(finding.evidence[0].kind, 'tainted-arg');
  assert.equal(finding.evidence[0].sink, 'yaml.load');
  assert.deepEqual(finding.evidence[0].taint.chain, ["parameter 'd' of function 'parse'"]);
  assert.match(finding.description, /parameter 'd' of function 'parse'/);
});

test('detector: taint flows through req.body, assignments, members, templates, binary', () => {
  const cases = [
    ['req.body', 'function h(req) { yaml.load(req.body); }', ["parameter 'req' of function 'h'", 'req.body']],
    ['assignment chain', 'function h(d) { const a = d; const b = a.name; yaml.load(b); }',
      ["parameter 'd' of function 'h'", 'a', 'a.name', 'b']],
    ['template', 'function h(n) { const m = `hi ${n}`; yaml.load(m); }',
      ["parameter 'n' of function 'h'", 'm']],
    ['binary', 'function h(d) { yaml.load(d + "!"); }', ["parameter 'd' of function 'h'"]],
    ['argv', 'const d = process.argv[2]; yaml.load(d);', ['process.argv', 'process.argv[2]', 'd']],
    ['class method', 'class H { handle(req) { return yaml.load(req.body); } }',
      ["parameter 'req' of function 'handle'", 'req.body']],
    ['for-of', 'function h(items) { for (const item of items) { yaml.load(item); } }',
      ["parameter 'items' of function 'h'", 'item']],
    ['optional chain', 'function h(d) { yaml?.load(d); }', ["parameter 'd' of function 'h'"]],
  ];
  for (const [label, content, chain] of cases) {
    const result = run(content);
    assert.equal(result.findings.length, 1, `${label}: one finding`);
    assert.equal(result.findings[0].evidence[0].kind, 'tainted-arg', label);
    assert.deepEqual(result.findings[0].evidence[0].taint.chain, chain, label);
  }
});

test('detector: every sink spelling with a tainted argument', () => {
  for (const sink of ['yaml.load', 'YAML.load', 'yaml.loadAll', 'unserialize']) {
    const result = run(`function h(d) { return ${sink}(d); }`);
    assert.equal(result.findings.length, 1, sink);
    assert.equal(result.findings[0].evidence[0].sink, sink);
  }
});

test('detector: aliased sink calls are reported even with a clean argument', () => {
  const cases = [
    ['simple alias', 'const l = yaml.load; l("static");', 'l', 'yaml.load'],
    ['computed alias', 'const l = yaml["load"]; l(x);', 'l', 'yaml.load'],
    ['destructured alias', 'const { load } = yaml; load(userInput);', 'load', 'yaml.load'],
    ['renamed destructured alias', 'const { load: l } = yaml; l(x);', 'l', 'yaml.load'],
    ['alias through identifier', 'const l = yaml.load; const m = l; m(x);', 'm', 'yaml.load'],
  ];
  for (const [label, content, aliasName, sink] of cases) {
    const result = run(content);
    assert.equal(result.findings.length, 1, `${label}: one finding`);
    assert.equal(result.findings[0].evidence[0].kind, 'aliased-call', label);
    assert.equal(result.findings[0].evidence[0].alias.name, aliasName, label);
    assert.equal(result.findings[0].evidence[0].alias.boundTo, sink, label);
  }
});

test('detector: branch join keeps taint from either path', () => {
  const result = run('function h(d, c) { let x = "clean"; if (c) { x = d; } yaml.load(x); }');
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].kind, 'tainted-arg');
});

test('detector: sink call inside a template interpolation carries the right position', () => {
  const result = run('function h(d) {\n  const s = `a${yaml.load(d)}b`;\n}');
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].line, 2);
  assert.equal(result.findings[0].evidence[0].column, 17);
});

// ------------------------------------------------------- negative cases

test('detector: clean arguments, safe loaders, and prose are not findings', () => {
  const contents = [
    'yaml.load("static");',
    'const x = "static"; yaml.load(x);',
    'function h(d) { return JSON.parse(d); }',
    'function h(d) { return yaml.safeLoad(d); }',
    '// yaml.load(userInput)\nconst a = 1;',
    'const s = "yaml.load(userInput)";',
    'const s = `yaml.load(userInput)`;',
    '/* yaml.load(userInput) */ const a = 1;',
    'function h(d) { yaml.load(); }',
    'let l = yaml.load; l = 5; l(x);',
    'function h(d) { const pickle = { loads(x) { return x; } }; return pickle.loads(d); }',
    'const notYaml = { load(x) { return x; } }; function h(d) { notYaml.load(d); }',
  ];
  for (const content of contents) {
    const result = run(content);
    assert.equal(result.findings.length, 0, `no finding for: ${content}`);
    assert.equal(result.skipped, 0, `not skipped for: ${content}`);
  }
});

// Non-JavaScript content is skipped, not scanned (round 119): the
// old subset parser over-accepted a bare `import pickle` (Python,
// not JavaScript); Acorn correctly rejects it, so the record is
// counted in `skipped` with a positioned parse error and never
// silently scanned.
test('detector: non-JavaScript content is skipped, not scanned', () => {
  const result = run('import pickle\npickle.loads(data)');
  assert.equal(result.findings.length, 0, 'no finding for non-JS content');
  assert.equal(result.skipped, 1, 'non-JS content skipped');
  assert.match(result.errors[0], /failed to parse content as JavaScript/);
});

test('detector: a sink in a comment and a sink in code are told apart', () => {
  const result = run('// yaml.load(userInput)\nfunction h(d) { return yaml.load(d); }');
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].line, 2);
});

// ------------------------------------------------------------- envelope

test('detector: batch records follow the stub convention', () => {
  const result = detect({
    tool: 'my-tool',
    results: [
      { content: 'function h(d) { return yaml.load(d); }', ...IDS },
      { content: 'yaml.load("static");', ...IDS },
      { content: '', ...IDS },
    ],
  }, {});
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'my-tool');
  assert.equal(result.skipped, 1);
  assert.equal(result.errors.length, 1);
});

test('detector: non-object input throws DETECTOR_INVALID_INPUT', () => {
  for (const bad of [null, 'x', 42, ['a']]) {
    assert.throws(() => detect(bad, {}), /DETECTOR_INVALID_INPUT/);
  }
});

test('detector: missing content, oversized content, non-JS language, and parse errors skip', () => {
  assert.equal(runRecord({ content: '' }).skipped, 1);
  assert.equal(runRecord({ content: 'x'.repeat(1_000_001) }).skipped, 1);
  assert.equal(runRecord({ content: 'yaml.load(x);', language: 'python' }).skipped, 1);
  const parsed = runRecord({ content: 'const x = ;' });
  assert.equal(parsed.skipped, 1);
  assert.match(parsed.errors[0], /failed to parse content as JavaScript/);
  assert.match(parsed.errors[0], /line 1, column 11/);
});

test('detector: ids come from defaults when the record omits them', () => {
  const result = detect(
    { content: 'function h(d) { return yaml.load(d); }' },
    { session_id: 'ds', target_id: 'dt', asset_id: 'da' },
  );
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].session_id, 'ds');
  assert.equal(result.findings[0].target_id, 'dt');
  assert.equal(result.findings[0].asset_id, 'da');
});

test('detector: finding ids are deterministic and carry no literal value', () => {
  const content = 'function h(d) { const secret = "hunter2-not-a-real-secret"; return yaml.load(d); }';
  const first = run(content);
  const second = run(content);
  assert.equal(first.findings.length, 1);
  assert.equal(first.findings[0].finding_id, second.findings[0].finding_id);
  assert.ok(!JSON.stringify(first.findings).includes('hunter2-not-a-real-secret'),
    'no literal value may appear in a finding');
  assert.ok(!JSON.stringify(first.findings).includes('return yaml.load(d)'),
    'no source line may appear in a finding');
});

test('detector: per-record cap truncates visibly, never silently', () => {
  const lines = ['function h(d) {'];
  for (let i = 0; i < 101; i += 1) lines.push('  yaml.load(d);');
  lines.push('}');
  const result = run(lines.join('\n'));
  assert.equal(result.findings.length, 100);
  assert.ok(result.errors.some((error) => /truncated/.test(error)), 'truncation must be recorded');
});

test('detector: resolves through getDetector as tainted-deserialize', () => {
  const resolved = getDetector('tainted-deserialize', process.cwd());
  assert.equal(resolved.source, 'tainted-deserialize');
  assert.equal(typeof resolved.detector, 'function');
});
