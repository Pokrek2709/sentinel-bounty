'use strict';

// Variant search (round 226): sibling/variant candidate generation
// from a confirmed finding. Unit tests over synthetic source plus
// integration validation against material we already hold: the
// round-225 Web2 lab, the labelled smart-contract corpus, the PHP
// corpus samples, and the Web2 transcript fixtures. Candidates are
// never findings; these tests pin candidate generation, guard
// annotation, and honest candidate precision — not exploitability.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(__dirname, '..');
const {
  deriveStructuralPattern,
  searchVariants,
  scoreCandidates,
} = require('../src/analysis/variant-search');

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? walk(full) : [full];
  });
}

function sourcesUnder(relDir, ext) {
  return walk(path.join(ROOT, relDir))
    .filter((file) => file.endsWith(ext))
    .map((file) => ({
      file: path.relative(ROOT, file),
      content: fs.readFileSync(file, 'utf8'),
    }));
}

const labSource = () => ({
  file: 'lab/web2-lab-app.js',
  content: fs.readFileSync(path.join(ROOT, 'lab/web2-lab-app.js'), 'utf8'),
});

// --- unit: structural derivation ----------------------------------

test('structural derivation keeps members/callees, placeholders the rest', () => {
  assert.equal(
    deriveStructuralPattern('const invoice = invoices.get(invoiceMatch[1]);').shape,
    'const <id> = <id> . get ( <id> [ <num> ] ) ;');
  assert.equal(
    deriveStructuralPattern('payable(tx.origin).transfer(amount);').shape,
    'payable ( tx . origin ) . transfer ( <id> ) ;');
  // PHP '.' is concatenation, not member access: $target stays a
  // placeholder, shell_exec stays the callee.
  assert.equal(
    deriveStructuralPattern("$cmd = shell_exec('ping -c 4 ' . $target);",
      { language: 'php' }).shape,
    '<$var> = shell_exec ( <string> . <$var> ) ;');
});

test('seed structural search finds siblings, excludes and marks the seed', () => {
  const source = {
    file: 'app.js',
    content: [
      'const invoice = invoices.get(invoiceMatch[1]);',
      'const order = orders.get(orderMatch[1]);',
      'const user = users.get(username);',
    ].join('\n'),
  };
  const result = searchVariants([source], {
    pattern: {
      seedLine: 'const invoice = invoices.get(invoiceMatch[1]);',
      guardProfile: 'ownership',
    },
    seedPin: { file: 'app.js', line: 1 },
  });
  assert.deepEqual(result.candidates.map((c) => c.pin), ['app.js:2']);
  assert.equal(result.candidates[0].verdict, 'candidate-not-a-finding');
  const withSeed = searchVariants([source], {
    pattern: { seedLine: 'const invoice = invoices.get(invoiceMatch[1]);' },
    seedPin: { file: 'app.js', line: 1 },
    includeSeed: true,
  });
  assert.equal(withSeed.candidates.find((c) => c.line === 1).isSeed, true);
});

test('exact mode matches only the literal seed line shape', () => {
  const source = {
    file: 'app.js',
    content: 'const a = x.get(m[1]);\nconst b = y.get(n[1]);\n',
  };
  const result = searchVariants([source], {
    pattern: { seedLine: 'const a = x.get(m[1]);', mode: 'exact' },
  });
  assert.deepEqual(result.candidates.map((c) => c.line), [1]);
});

test('comments are not candidates; string contents still match', () => {
  const source = {
    file: 'Vault.sol',
    content: [
      '// the owner check reads tx.origin instead of msg.sender',
      '/* tx.origin in a block comment */',
      'require(tx.origin == owner, "only owner");',
    ].join('\n'),
  };
  const result = searchVariants([source], { pattern: { shape: 'solidity-tx-origin' } });
  assert.deepEqual(result.candidates.map((c) => c.line), [3]);

  const php = {
    file: 'search.php',
    content: [
      '// $query = "SELECT * FROM users WHERE id = \'$id\'";',
      '$query = "SELECT * FROM users WHERE id = \'$id\'";',
    ].join('\n'),
  };
  const phpResult = searchVariants([php], { pattern: { shape: 'php-sql-interpolation' } });
  assert.deepEqual(phpResult.candidates.map((c) => c.line), [2]);
});

test('pattern spec validation fails loudly', () => {
  const source = { file: 'a.js', content: 'x();' };
  assert.throws(() => searchVariants([source], { pattern: {} }), /exactly one/);
  assert.throws(
    () => searchVariants([source], { pattern: { shape: 'nope' } }), /unknown shape/);
  assert.throws(
    () => searchVariants([source], { pattern: { regex: '(a+)+' } }),
    /nested quantifiers/);
  assert.throws(() => searchVariants([], { pattern: { shape: 'solidity-tx-origin' } }),
    /at least one source/);
});

test('encoding guard must sit on the sink line, not the next line', () => {
  const source = {
    file: 'profile.js',
    content: [
      'return html(200, `<h1>${target.displayName}</h1>` +',
      '  `<p>${escapeHtml(target.bio)}</p>`);',
    ].join('\n'),
  };
  const result = searchVariants([source],
    { pattern: { shape: 'web2-unencoded-interpolation' } });
  assert.deepEqual(result.candidates.map((c) => [c.line, c.guard]), [[1, 'absent']]);
});

test('synthetic sibling set: vulnerable, safe, and noise are separated', () => {
  const source = {
    file: 'handlers.js',
    content: [
      'function invoiceHandler(req) {',
      '  const invoice = invoices.get(invoiceMatch[1]);', // seed (confirmed IDOR)
      '  return json(200, invoice);',
      '}',
      'function orderHandler(req) {',
      '  const order = orders.get(orderMatch[1]);', // true sibling, no ownership check
      '  return json(200, order);',
      '}',
      'function noteHandler(req) {',
      '  const note = notes.get(noteMatch[1]);', // safe sibling
      '  if (note.owner !== username) return json(403, {});',
      '  return json(200, note);',
      '}',
      'function profileHandler(req) {',
      '  const target = users.get(profileMatch[1]);', // intended-public: noise
      '  return json(200, target);',
      '}',
    ].join('\n'),
  };
  const result = searchVariants([source], {
    pattern: {
      seedLine: 'const invoice = invoices.get(invoiceMatch[1]);',
      guardProfile: 'ownership',
    },
    seedPin: { file: 'handlers.js', line: 2 },
  });
  const byLine = new Map(result.candidates.map((c) => [c.line, c]));
  assert.equal(byLine.get(6).guard, 'absent');
  assert.equal(byLine.get(6).reviewPriority, 'review-first');
  assert.equal(byLine.get(10).guard, 'present');
  assert.equal(byLine.get(10).reviewPriority, 'review-guard-present');
  assert.equal(byLine.get(15).guard, 'absent'); // noise is honestly review-first
  const score = scoreCandidates(result, [
    { file: 'handlers.js', line: 6, label: 'true-sibling' },
    { file: 'handlers.js', line: 10, label: 'safe-sibling' },
    { file: 'handlers.js', line: 15, label: 'noise' },
  ]);
  assert.equal(score.trueSiblingRecall, 1);
  assert.equal(score.occurrencePrecision, 2 / 3);
});

test('server-fetch shapes separate allowlisted from unguarded call sites', () => {
  const js = {
    file: 'webhook.js',
    content: [
      'async function testWebhook(req) {',
      '  const res = await fetch(req.body.url);',
      '  return res;',
      '}',
      'async function safeWebhook(req) {',
      '  if (!allowedHosts.includes(new URL(req.body.url).hostname)) throw new Error();',
      '  const res = await fetch(req.body.url);',
      '  return res;',
      '}',
    ].join('\n'),
  };
  const result = searchVariants([js], { pattern: { shape: 'web2-server-fetch' } });
  assert.deepEqual(result.candidates.map((c) => [c.line, c.guard]),
    [[2, 'absent'], [7, 'present']]);
  const php = {
    file: 'fetch.php',
    content: '<?php\n$body = file_get_contents($_GET[\'url\']);\n',
  };
  const phpResult = searchVariants([php], { pattern: { shape: 'php-server-fetch' } });
  assert.deepEqual(phpResult.candidates.map((c) => [c.line, c.guard]),
    [[2, 'absent']]);
});

// --- integration: round-225 Web2 lab -------------------------------

test('lab IDOR seed finds the notes sibling, guard-present, never a finding', () => {
  const result = searchVariants([labSource()], {
    pattern: {
      seedLine: 'const invoice = invoices.get(invoiceMatch[1]);',
      guardProfile: 'ownership',
    },
    seedPin: { file: 'lab/web2-lab-app.js', line: 182 },
  });
  const notes = result.candidates.find((c) => c.line === 191);
  assert.ok(notes, 'notes sibling must be a candidate');
  assert.equal(notes.guard, 'present');
  assert.equal(notes.reviewPriority, 'review-guard-present');
  assert.equal(notes.verdict, 'candidate-not-a-finding');
  assert.ok(notes.guardSignals.some((g) => g.signal === 'ownership-comparison'
    && g.line === 193));
  // The seed itself is excluded; the only other candidate is the
  // intended-public profile lookup (honest noise, review-first).
  assert.deepEqual(result.candidates.map((c) => c.line).sort((a, b) => a - b),
    [191, 245]);
  const score = scoreCandidates(result, [
    { file: 'lab/web2-lab-app.js', line: 191, label: 'safe-sibling' },
    { file: 'lab/web2-lab-app.js', line: 245, label: 'noise' },
  ]);
  assert.equal(score.safeSibling, 1);
  assert.equal(score.noise, 1);
  assert.equal(score.occurrencePrecision, 1 / 2);
});

test('lab object-lookup shape: auth alone is not an ownership guard', () => {
  const result = searchVariants([labSource()], {
    pattern: { shape: 'web2-object-lookup' },
    seedPin: { file: 'lab/web2-lab-app.js', line: 182 },
  });
  const byLine = new Map(result.candidates.map((c) => [c.line, c.guard]));
  // notes ownership-checked; profile and file lookups unguarded.
  assert.deepEqual([...byLine.entries()].sort((a, b) => a[0] - b[0]),
    [[191, 'present'], [245, 'absent'], [307, 'absent']]);
});

test('lab XSS shape finds only the unencoded display-name sink', () => {
  const result = searchVariants([labSource()],
    { pattern: { shape: 'web2-unencoded-interpolation' } });
  // Encoded bio (251) and encoded reflection (256) are not
  // candidates; bare template interpolation elsewhere is filtered.
  assert.deepEqual(result.candidates.map((c) => [c.line, c.guard]),
    [[250, 'absent']]);
});

// --- integration: labelled smart-contract corpus -------------------

test('corpus tx.origin shape: both occurrences, comments excluded', () => {
  const result = searchVariants(sourcesUnder('corpus', '.sol'),
    { pattern: { shape: 'solidity-tx-origin' } });
  assert.deepEqual(result.candidates.map((c) => c.pin), [
    'corpus/synthetic/sol-tx-origin-01.sol:16',
    'corpus/synthetic/sol-tx-origin-01.sol:17',
  ]);
});

test('corpus low-level call: unchecked seed absent, checked sites present', () => {
  const result = searchVariants(sourcesUnder('corpus', '.sol'),
    { pattern: { shape: 'solidity-low-level-call' } });
  assert.equal(result.summary.candidates, 11);
  assert.equal(result.summary.guardAbsent, 1);
  assert.equal(result.summary.guardPresent, 10);
  const absent = result.candidates.filter((c) => c.guard === 'absent');
  assert.deepEqual(absent.map((c) => c.pin),
    ['corpus/synthetic/sol-unchecked-call-01.sol:22']);
});

test('corpus ERC20 transfer: checked sites present, native/declaration excluded', () => {
  const result = searchVariants(sourcesUnder('corpus', '.sol'),
    { pattern: { shape: 'solidity-erc20-transfer' } });
  assert.equal(result.summary.candidates, 26);
  assert.equal(result.summary.guardPresent, 11);
  assert.equal(result.summary.guardAbsent, 15);
  const byPin = new Map(result.candidates.map((c) => [c.pin, c.guard]));
  assert.equal(byPin.get('corpus/synthetic/sol-unchecked-erc20-transfer-01.sol:29'),
    'absent');
  assert.equal(byPin.get('corpus/damn-vulnerable-defi/selfie/SelfiePool.sol:64'),
    'present');
  assert.equal(byPin.get('corpus/relay/r-e1/RelayExecutor.sol:278'), 'present');
  // Native ETH transfer (1 arg) and the interface declaration are
  // not this shape.
  assert.ok(![...byPin.keys()].some((pin) => pin.includes('ethernaut/king')));
  assert.ok(!byPin.has('corpus/synthetic/sol-unchecked-erc20-transfer-01.sol:16'));
});

test('corpus initializer shape separates unprotected from initializer-guarded', () => {
  const result = searchVariants(sourcesUnder('corpus', '.sol'),
    { pattern: { shape: 'solidity-unprotected-initializer' } });
  assert.deepEqual(result.candidates.map((c) => [c.pin, c.guard]), [
    ['corpus/synthetic/sol-unprotected-initializer-01.sol:19', 'absent'],
    ['corpus/damn-vulnerable-defi/climber/ClimberVault.sol:34', 'present'],
  ]);
});

// --- integration: PHP corpus and Web2 transcript fixtures ----------

test('PHP shapes each find their labelled sample and nothing else', () => {
  const php = sourcesUnder('corpus/php', '.php');
  const sqli = searchVariants(php, { pattern: { shape: 'php-sql-interpolation' } });
  assert.deepEqual(sqli.candidates.map((c) => [c.pin, c.guard]),
    [['corpus/php/DVWA-sqli/search-users.php:17', 'absent']]);
  const exec = searchVariants(php, { pattern: { shape: 'php-command-exec' } });
  assert.deepEqual(exec.candidates.map((c) => [c.pin, c.guard]),
    [['corpus/php/DVWA-exec/ping-host.php:17', 'absent']]);
});

test('Web2 transcript fixtures yield no source candidates (scope limit)', () => {
  const fixtures = sourcesUnder('corpus/web2-hunting/fixtures', '.txt');
  assert.ok(fixtures.length >= 10);
  for (const shape of ['web2-object-lookup', 'web2-unencoded-interpolation']) {
    const result = searchVariants(fixtures, { pattern: { shape } });
    assert.equal(result.summary.candidates, 0, shape);
  }
});

// --- integration: CLI ----------------------------------------------

test('CLI seed mode over the lab emits JSON candidates, local files only', async () => {
  const { stdout } = await execFileAsync('node', [
    path.join(ROOT, 'scripts/variant-search.cjs'),
    '--seed', 'lab/web2-lab-app.js:182',
    '--guard', 'ownership',
    '--json',
    'lab/web2-lab-app.js',
  ], { cwd: ROOT });
  const result = JSON.parse(stdout);
  assert.equal(result.summary.candidates, 2);
  assert.ok(result.candidates.every(
    (c) => c.verdict === 'candidate-not-a-finding'));
});

test('CLI refuses non-local paths and lists shapes', async () => {
  await assert.rejects(
    execFileAsync('node', [
      path.join(ROOT, 'scripts/variant-search.cjs'),
      '--shape', 'solidity-tx-origin', 'https://example.test/x.sol',
    ], { cwd: ROOT }),
    /refusing non-local path/);
  const { stdout } = await execFileAsync('node', [
    path.join(ROOT, 'scripts/variant-search.cjs'), '--list-shapes',
  ], { cwd: ROOT });
  assert.match(stdout, /web2-object-lookup/);
  assert.match(stdout, /php-sql-interpolation/);
});
