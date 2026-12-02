// Tests for round 167 (G-16): the TypeScript type-stripper in
// `src/detection/ts-type-strip.js` and its fallback hook in
// `parseJavaScript` (raw module, then raw script, strip-and-retry
// only when both fail). The stripper blanks TS-only syntax with
// spaces, so stripped output keeps the source length and newlines.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripTypeScript } = require('../src/detection/ts-type-strip');
const { parseJavaScript } = require('../src/detection/js-parser');

const CORPUS = path.join(__dirname, '..', 'corpus', 'relay', 'n1', 'solana-vm-index.ts');

function strippedParses(source) {
  return parseJavaScript(source);
}

test('strip: same length and same newline count', () => {
  const src = fs.readFileSync(CORPUS, 'utf8');
  const out = stripTypeScript(src);
  assert.equal(out.length, src.length);
  assert.equal((out.match(/\n/g) || []).length, (src.match(/\n/g) || []).length);
});

test('strip: corpus relay-n1 parses (failed at line 35 before)', () => {
  const src = fs.readFileSync(CORPUS, 'utf8');
  const ast = strippedParses(src);
  assert.equal(ast.type, 'Program');
  const exported = ast.body.find((n) => n.type === 'ExportNamedDeclaration');
  assert.equal(exported.declaration.id.name, 'SolanaVmAttestor');
  const methods = exported.declaration.body
    .filter((m) => m.type === 'MethodDefinition').map((m) => m.key.name);
  assert.deepEqual(methods, ['constructor', 'getDepositoryDepositMessages',
    '_measureFinality', 'getDepositoryWithdrawalMessage',
    'getSolverPaidAmount', 'verifySolverCalls', '_extractInstructionsAndKeys']);
  assert.deepEqual(exported.declaration.body
    .filter((m) => m.type === 'ClassField').map((m) => m.key.name),
  ['instructionCoder']);
});

test('strip: import type / export type / interface / type / enum / declare', () => {
  assert.doesNotThrow(() => strippedParses(
    'import type { A } from "./x";\n'
    + 'export type { B } from "./y";\n'
    + 'interface Foo { a: string; }\n'
    + 'type Bar = { b: number };\n'
    + 'enum Baz { One, Two }\n'
    + 'declare const q: string;\n'
    + 'const ok = 1;\n'));
});

test('strip: modifiers, param and return annotations, generics', () => {
  const ast = strippedParses(
    'class A {\n'
    + '  private readonly x: string;\n'
    + '  public async m(a: string, b?: number): Promise<string> {\n'
    + '    const s = new Set<string>();\n'
    + '    return a;\n'
    + '  }\n'
    + '}\n');
  const cls = ast.body[0];
  assert.equal(cls.body[0].type, 'ClassField');
  assert.equal(cls.body[0].key.name, 'x');
});

test('strip: as / satisfies casts and non-null assertion', () => {
  assert.doesNotThrow(() => strippedParses(
    'const a = x as { n: number };\n'
    + 'const b = y satisfies Foo;\n'
    + 'const c = z!.toString();\n'
    + 'const d = w as string[];\n'));
});

test('strip: inline object type in parameter and implements', () => {
  assert.doesNotThrow(() => strippedParses(
    'class C implements Iface {\n'
    + '  f(opts?: { mode?: string }): void { return; }\n'
    + '}\n'));
});

test('strip: does not touch object literals, ternaries, comparisons', () => {
  const src = 'const o = {a: 1};\nconst t = c ? 1 : -1;\nconst u = a < b;\n'
    + 'const v = f(0) ? g(1) : h(2);\n';
  assert.equal(stripTypeScript(src), src);
  assert.doesNotThrow(() => strippedParses(src));
});

test('strip: does not touch optional chaining', () => {
  const src = 'const v = a?.b?.c;\nconst w = x?.[0];\nconst z = f?.(1);\n';
  assert.equal(stripTypeScript(src), src);
});

test('strip: does not strip inside strings, comments, template text, regex', () => {
  const src = 'const a = "x as string";\n'
    + '// const b: string = 1;\n'
    + '/* import type { Q } from "z"; */\n'
    + 'const t = `value as ${"inner: text"}`;\n'
    + 'const r = /as \\/ string/g;\n';
  assert.equal(stripTypeScript(src), src);
});

test('strip: generics only when followed by a call', () => {
  const stripped = stripTypeScript('const s = new Set<string>();\nconst c = a < b;\n');
  assert.match(stripped, /new Set +\(\);/);
  assert.match(stripped, /a < b/);
});

test('strip: spaced comparison a < b>(c) keeps its operator (r167 coordinator)', () => {
  // A `<` with whitespace before it is a comparison, not a generic:
  // without the adjacency guard the strip turned `a < b>(c)` into
  // a call `a (c)`. The shape only matters on files that already
  // failed the raw parse, so this pins the fallback, not JS input.
  const src = 'function f(x: number): void {\n  const r = a < b>(c);\n  return;\n}\n';
  assert.match(stripTypeScript(src), /a < b>\(c\)/);
  assert.doesNotThrow(() => strippedParses(src));
});

test('strip: ternary colon after a call is not a return type', () => {
  const src = 'const t = instruction.data.length >= 1 ? instruction.data.readUInt8(0) : -1;\n';
  assert.equal(stripTypeScript(src), src);
});

test('strip: return type with function type and union object type', () => {
  assert.doesNotThrow(() => strippedParses(
    'function f(cb: (a: string) => void): A | { b: string } {\n'
    + '  cb("x");\n'
    + '  return { b: "y" };\n'
    + '}\n'));
});

test('strip: import alias `as` is not a cast', () => {
  const src = 'import { foo as bar } from "./m";\nimport * as ns from "./n";\n';
  assert.equal(stripTypeScript(src), src);
});

test('strip: plain JS passes through unchanged', () => {
  const src = 'const x = {a: 1};\nif (a < b) { foo(0); }\nconst r = /a+b/g;\n';
  assert.equal(stripTypeScript(src), src);
});

test('parse: invalid JS still throws after strip fails too', () => {
  assert.throws(() => parseJavaScript('const x = ;'), /Unexpected token/);
});

// End-to-end (round 167, Builder A2): the corpus file through the
// detectors, in-process via `runDetector`, with the record shaped
// exactly like the harness builds it in `scripts/measure-recall.cjs`
// (`{ content, filename: label.file, ...ids }`). The 13 tainted-JS
// detectors and `all-js` share the same `parseJavaScript` hook, so
// a strip failure would surface as `skipped` on every one of them.
const { runDetector, getDetector } = require('../src/detection/detector');

const TAINTED_JS_DETECTORS = [
  'tainted-deserialize',
  'tainted-command-execution',
  'tainted-sql',
  'tainted-xss',
  'tainted-ssti',
  'tainted-path-traversal',
  'tainted-ssrf',
  'tainted-ldap',
  'tainted-xpath',
  'tainted-open-redirect',
  'tainted-xxe',
  'tainted-redos',
  'tainted-prototype-pollution',
];

const E2E_IDS = {
  session_id: 'ts-strip-e2e-session',
  target_id: 'ts-strip-e2e-target',
  asset_id: 'relay-n1',
};

function corpusRecord() {
  return {
    content: fs.readFileSync(CORPUS, 'utf8'),
    filename: 'relay/n1/solana-vm-index.ts',
    ...E2E_IDS,
  };
}

test('e2e: corpus relay-n1 parses under all-js and all 13 tainted-JS detectors', () => {
  const record = corpusRecord();
  const allJs = runDetector(getDetector('all-js').detector, record, E2E_IDS);
  assert.equal(allJs.skipped, 0);
  assert.deepEqual(allJs.errors, []);
  assert.equal(allJs.findings.length, 0);
  for (const name of TAINTED_JS_DETECTORS) {
    const result = runDetector(getDetector(name).detector, record, E2E_IDS);
    assert.equal(result.skipped, 0, `${name} skipped`);
    assert.deepEqual(result.errors, [], `${name} errors`);
    assert.equal(result.findings.length, 0, `${name} findings`);
  }
});

test('e2e: relay-n1 is caught by ts-attestor-balance-delta, not by the tainted family', () => {
  const record = corpusRecord();
  const result = runDetector(
    getDetector('ts-attestor-balance-delta').detector, record, E2E_IDS);
  assert.equal(result.skipped, 0);
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 1);
  const [finding] = result.findings;
  const [evidence] = finding.evidence;
  assert.equal(evidence.function, 'getSolverPaidAmount');
  assert.equal(evidence.enclosing_function, 'getSolverPaidAmount');
  assert.equal(evidence.collectionLine, 609);
  assert.equal(evidence.warnLine, 618);
  assert.equal(evidence.returnLine, 641);
  assert.match(evidence.returnMatch, /return BigInt\(postBalance\) - BigInt\(preBalance\)/);
});

test('e2e: finding line pins to the source line past stripped annotations', () => {
  // Annotations sit on lines 2-6 (interface block, annotated
  // parameters, annotated const); the sink call is on line 7.
  // Stripping blanks those annotations with spaces, so the sink
  // line must still read 7 — the source line, not a shifted one.
  const src = 'import { exec } from \'child_process\';\n'
    + 'interface Opts {\n'
    + '  mode: string;\n'
    + '}\n'
    + 'function run(cmd: string, opts: Opts): void {\n'
    + '  const q: string = cmd;\n'
    + '  exec(q);\n'
    + '}\n';
  const result = runDetector(
    getDetector('tainted-command-execution').detector,
    { content: src, filename: 'line-pin.ts', ...E2E_IDS }, E2E_IDS);
  assert.equal(result.skipped, 0);
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].line, 7);
  assert.equal(result.findings[0].evidence[0].column, 3);
});

test('regression: valid JS parses identically, invalid TS still fails', () => {
  const valid = 'const o = {a: 1};\nconst t = c ? 1 : -1;\nconst u = a < b;\n'
    + 'const r = /a+b/g;\nconst v = a?.b?.c;\n';
  assert.equal(stripTypeScript(valid), valid);
  assert.equal(parseJavaScript(valid).type, 'Program');
  // A type annotation cannot rescue a broken statement: the strip
  // leaves `const x: string = ;` as `const x         = ;`, which
  // still fails — the fallback never turns invalid code into a
  // parseable-but-wrong program.
  assert.throws(() => parseJavaScript('const x: string = ;\n'), /Unexpected token/);
  // Known limitation (documented): an overload / abstract-method
  // signature with `;` after the return type is left alone, so
  // the file fails to parse and is skipped — the safe fallback.
  assert.throws(() => parseJavaScript(
    'function f(a: string): void;\nfunction f(a: any) { return a; }\n'),
  /Unexpected token/);
});
