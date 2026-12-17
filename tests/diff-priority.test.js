'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const { prioritizeDiff, WEIGHTS } = require('../src/analysis/diff-priority');

const CLI = path.join(__dirname, '..', 'scripts', 'diff-priority.cjs');

// Synthetic discrimination fixture (not a real target): one diff in
// which a guard is deleted, a new external fund function appears, a
// parameter list changes, access control is dropped, a fund line is
// rewritten, and a comment is reworded. The ranking must follow the
// weight order, with the cosmetic change last.
const FIXTURE_DIFF = `diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -10,7 +10,6 @@ contract Vault {
     function withdraw(uint256 amount) external {
-        require(amount <= balances[msg.sender], "insufficient");
         balances[msg.sender] -= amount;
         token.transfer(msg.sender, amount);
     }
@@ -20,3 +19,7 @@ contract Vault {
     function deposit(uint256 amount) external {
         balances[msg.sender] += amount;
     }
+    function sweepFees(address to) external {
+        token.transfer(to, fees);
+    }
diff --git a/src/Config.sol b/src/Config.sol
--- a/src/Config.sol
+++ b/src/Config.sol
@@ -5,3 +5,3 @@ contract Config {
-    function setFee(uint256 fee) external onlyOwner {
+    function setFee(uint256 fee, address recipient) external onlyOwner {
         feeBps = fee;
     }
diff --git a/src/Admin.sol b/src/Admin.sol
--- a/src/Admin.sol
+++ b/src/Admin.sol
@@ -5,3 +5,3 @@ contract Admin {
-    function pause() external onlyOwner {
+    function pause() external {
         paused = true;
     }
diff --git a/src/Payout.sol b/src/Payout.sol
--- a/src/Payout.sol
+++ b/src/Payout.sol
@@ -5,3 +5,3 @@ contract Payout {
     function pay(address to, uint256 amount) external {
-        token.transfer(to, amount);
+        token.transfer(to, amount * 2);
     }
diff --git a/src/Notes.sol b/src/Notes.sol
--- a/src/Notes.sol
+++ b/src/Notes.sol
@@ -1,3 +1,3 @@
-// Vault notes, first draft.
+// Vault notes, final wording.
 contract Notes {}
`;

function byFunction(result, name) {
  return result.priorities.find((i) => i.function === name);
}

test('discrimination: guard removed ranks first, cosmetic refactor last', () => {
  const r = prioritizeDiff({ basePin: 'audit-pin', headPin: 'head-pin', diff: FIXTURE_DIFF });
  assert.equal(r.status, 'ok');
  assert.equal(r.priorities[0].function, 'withdraw');
  assert.equal(r.priorities[0].band, 'audit-first');
  assert.ok(r.priorities[0].categories.some((c) => c.category === 'guard-removed'));
  const last = r.priorities[r.priorities.length - 1];
  assert.equal(last.file, 'src/Notes.sol');
  assert.equal(last.band, 'cosmetic');
  assert.ok(r.priorities[0].score > last.score * 10);
});

test('weight order: new function > parameter > access-control > fund path > cosmetic', () => {
  const r = prioritizeDiff({ basePin: 'a', headPin: 'b', diff: FIXTURE_DIFF });
  const order = ['withdraw', 'sweepFees', 'setFee', 'pause', 'pay'];
  const scores = order.map((name) => byFunction(r, name).score);
  for (let i = 1; i < scores.length; i += 1) {
    assert.ok(scores[i - 1] > scores[i], `${order[i - 1]} ${scores[i - 1]} > ${order[i]} ${scores[i]}`);
  }
  assert.ok(byFunction(r, 'sweepFees').categories.some((c) => c.category === 'new-function'));
  assert.ok(byFunction(r, 'sweepFees').categories.some((c) => c.category === 'fund-path-changed'));
  assert.ok(byFunction(r, 'setFee').categories.some((c) => c.category === 'parameter-changed'));
  // onlyOwner kept through the signature rewrite: no access flag.
  assert.ok(!byFunction(r, 'setFee').categories.some((c) => c.category === 'access-control-changed'));
  assert.ok(byFunction(r, 'pause').categories.some((c) => c.category === 'access-control-changed'));
  assert.ok(byFunction(r, 'pay').categories.some((c) => c.category === 'fund-path-changed'));
  assert.ok(WEIGHTS['guard-removed'] > WEIGHTS['new-function']);
  assert.ok(WEIGHTS['new-function'] > WEIGHTS['parameter-changed']);
  assert.ok(WEIGHTS['parameter-changed'] > WEIGHTS['access-control-changed']);
  assert.ok(WEIGHTS['access-control-changed'] > WEIGHTS['fund-path-changed']);
  assert.ok(WEIGHTS['fund-path-changed'] > WEIGHTS['cosmetic-or-comment']);
});

test('every item carries a reason per category and evidence', () => {
  const r = prioritizeDiff({ basePin: 'a', headPin: 'b', diff: FIXTURE_DIFF });
  for (const item of r.priorities) {
    assert.equal(item.reasons.length >= item.categories.length, true);
    for (const c of item.categories) assert.ok(c.reason.length > 0);
  }
  assert.match(byFunction(r, 'withdraw').reasons.join(' '), /guard line\(s\) removed/);
});

test('fail-closed: missing pin produces no list, never a fabricated ranking', () => {
  for (const input of [
    { headPin: 'b', diff: FIXTURE_DIFF },
    { basePin: 'a', diff: FIXTURE_DIFF },
    { basePin: '', headPin: 'b', diff: FIXTURE_DIFF },
  ]) {
    const r = prioritizeDiff(input);
    assert.equal(r.status, 'missing-pin');
    assert.deepEqual(r.priorities, []);
    assert.match(r.note, /fail-closed/);
  }
});

test('fail-closed: empty diff is stated honestly, not as clean', () => {
  const r = prioritizeDiff({ basePin: 'a', headPin: 'a', diff: '' });
  assert.equal(r.status, 'empty-diff');
  assert.deepEqual(r.priorities, []);
  assert.match(r.note, /not a clean bill of health/);
});

test('invalid input throws instead of ranking garbage', () => {
  assert.throws(() => prioritizeDiff({ basePin: 'a', headPin: 'b', diff: 'not a diff' }),
    /not a unified diff/);
  assert.throws(() => prioritizeDiff({ basePin: 'a', headPin: 'b', diff: 42 }), TypeError);
  assert.throws(() => prioritizeDiff(null), TypeError);
});

test('guard moved by a refactor cancels; guard rewritten is guard-changed', () => {
  const moved = `diff --git a/src/V.sol b/src/V.sol
--- a/src/V.sol
+++ b/src/V.sol
@@ -5,4 +5,4 @@ contract V {
     function f(uint256 x) external {
-        require(x > 0, "zero");
         total += x;
+        require(x > 0, "zero");
     }
`;
  const r1 = prioritizeDiff({ basePin: 'a', headPin: 'b', diff: moved });
  assert.ok(!r1.priorities[0].categories.some((c) => c.category.startsWith('guard-')));

  const weakened = moved.replace('+        require(x > 0, "zero");',
    '+        require(x >= 0, "zero");');
  const r2 = prioritizeDiff({ basePin: 'a', headPin: 'b', diff: weakened });
  assert.ok(r2.priorities[0].categories.some((c) => c.category === 'guard-changed'));
  assert.ok(!r2.priorities[0].categories.some((c) => c.category === 'guard-removed'));
});

test('guard deleted from a test file cannot outrank production changes', () => {
  const diff = FIXTURE_DIFF + `diff --git a/tests/Vault.t.sol b/tests/Vault.t.sol
--- a/tests/Vault.t.sol
+++ b/tests/Vault.t.sol
@@ -5,3 +5,2 @@ contract VaultTest {
     function testWithdraw() public {
-        require(amount <= balance, "insufficient");
     }
`;
  const r = prioritizeDiff({ basePin: 'a', headPin: 'b', diff });
  const testItem = r.priorities.find((i) => i.file.startsWith('tests/'));
  assert.ok(testItem.score <= 5);
  assert.equal(r.priorities[0].function, 'withdraw');
});

test('binary change is uninspectable, not silently low', () => {
  const diff = `diff --git a/lib/blob.bin b/lib/blob.bin
Binary files a/lib/blob.bin and b/lib/blob.bin differ
`;
  const r = prioritizeDiff({ basePin: 'a', headPin: 'b', diff });
  assert.equal(r.priorities[0].categories[0].category, 'binary-uninspectable');
  assert.match(r.priorities[0].reasons[0], /cannot be inspected/);
});

// End-to-end on a real local git repo: two pins, guard deleted in
// one file, comment reworded in another. The CLI must rank the
// guard deletion first and the cosmetic change last.
test('CLI on a fixture repo: guard-removed file outranks cosmetic refactor', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'diff-priority-'));
  try {
    const git = (...a) => execFileSync('git', ['-C', dir, ...a], { encoding: 'utf8' });
    git('init', '-q');
    git('config', 'user.email', 'lab@example.invalid');
    git('config', 'user.name', 'lab');
    fs.mkdirSync(path.join(dir, 'src'));
    fs.writeFileSync(path.join(dir, 'src', 'Vault.sol'), [
      'contract Vault {',
      '    function withdraw(uint256 amount) external {',
      '        require(amount <= balances[msg.sender], "insufficient");',
      '        balances[msg.sender] -= amount;',
      '        token.transfer(msg.sender, amount);',
      '    }',
      '}',
      '',
    ].join('\n'));
    fs.writeFileSync(path.join(dir, 'src', 'Notes.sol'),
      '// first draft wording\ncontract Notes {}\n');
    git('add', '-A');
    git('commit', '-qm', 'audit pin');
    const base = git('rev-parse', 'HEAD').trim();

    fs.writeFileSync(path.join(dir, 'src', 'Vault.sol'), [
      'contract Vault {',
      '    function withdraw(uint256 amount) external {',
      '        balances[msg.sender] -= amount;',
      '        token.transfer(msg.sender, amount);',
      '    }',
      '}',
      '',
    ].join('\n'));
    fs.writeFileSync(path.join(dir, 'src', 'Notes.sol'),
      '// final polished wording\ncontract Notes {}\n');
    git('add', '-A');
    git('commit', '-qm', 'head pin');
    const head = git('rev-parse', 'HEAD').trim();

    const out = execFileSync('node',
      [CLI, '--repo', dir, '--base', base, '--head', head], { encoding: 'utf8' });
    const r = JSON.parse(out);
    assert.equal(r.status, 'ok');
    assert.equal(r.priorities[0].file, 'src/Vault.sol');
    assert.ok(r.priorities[0].categories.some((c) => c.category === 'guard-removed'));
    const last = r.priorities[r.priorities.length - 1];
    assert.equal(last.file, 'src/Notes.sol');
    assert.equal(last.band, 'cosmetic');

    // Same pin twice: honest empty diff, exit 1.
    const empty = spawnSync('node',
      [CLI, '--repo', dir, '--base', base, '--head', base], { encoding: 'utf8' });
    assert.equal(empty.status, 1);
    assert.equal(JSON.parse(empty.stdout).status, 'empty-diff');

    // Nonexistent pin: fail-closed, exit 1, no list, no fetch.
    const missing = spawnSync('node',
      [CLI, '--repo', dir, '--base', 'deadbeefdeadbeef', '--head', head], { encoding: 'utf8' });
    assert.equal(missing.status, 1);
    const missingResult = JSON.parse(missing.stdout);
    assert.equal(missingResult.status, 'missing-pin');
    assert.deepEqual(missingResult.priorities, []);
    assert.match(missingResult.note, /no fetch is attempted/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI markdown render lists rank, band, and reasons', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'diff-priority-md-'));
  try {
    const patch = path.join(dir, 'change.patch');
    fs.writeFileSync(patch, FIXTURE_DIFF);
    const out = execFileSync('node',
      [CLI, '--diff-file', patch, '--base', 'audit-pin', '--head', 'head-pin',
        '--format', 'markdown'], { encoding: 'utf8' });
    assert.match(out, /## 1\. src\/Vault\.sol — withdraw \[audit-first, score 60/);
    assert.match(out, /guard line\(s\) removed/);
    assert.match(out, /cosmetic/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
