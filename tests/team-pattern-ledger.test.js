'use strict';
// Team-pattern ledger discrimination (round 287): the seed must
// answer per program (Maxy governance + SDK) and per bug class
// (Chainlink F1/F2 missing-code-check, F3/F4 oracle edges kept
// distinct), a class query must transfer across programs ranked
// below own history, writing the same entry twice must not
// double it, new evidence on the same observation must merge
// into one entry, and a conflicting observation must be declared
// and NOT written until an explicit supersede. An unknown
// program reads "no pattern recorded", never "clean".
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const test = require('node:test');
const {
  LEDGER_TEMPLATE,
  parseLedger,
  addEntry,
  queryLedger,
  renderLedgerMarkdown,
} = require('../src/analysis/team-pattern-ledger');
const { RECON_TEMPLATE } = require('../src/verification/recon-scope');

const SEED_PATH = path.join(__dirname, '..', 'knowledge', 'team-pattern-ledger.json');
const CLI = path.join(__dirname, '..', 'scripts', 'team-pattern-ledger.cjs');
const seed = () => parseLedger(fs.readFileSync(SEED_PATH, 'utf8'));

function runCli(args, expectFail = false) {
  try {
    const stdout = execFileSync('node', [CLI, ...args], { encoding: 'utf8' });
    assert.equal(expectFail, false, `CLI unexpectedly succeeded: ${args.join(' ')}`);
    return { code: 0, stdout };
  } catch (err) {
    assert.equal(expectFail, true, `CLI failed: ${args.join(' ')}\n${err.stderr || err.stdout}`);
    return { code: err.status, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('seed parses: 8 entries over maxy/exponent/chainlink/polyester (r291 entry appended), all four kinds represented', () => {
  const ledger = seed();
  assert.equal(ledger.entries.length, 8);
  assert.deepEqual(
    [...new Set(ledger.entries.map((e) => e.program))].sort(),
    ['chainlink', 'exponent', 'maxy', 'polyester'],
  );
  assert.deepEqual(
    [...new Set(ledger.entries.map((e) => e.pattern_kind))].sort(),
    ['config-vs-claim', 'escaped-bug-class', 'shallow-audit', 'sloppy-area'],
  );
  for (const entry of ledger.entries) {
    assert.ok(entry.check.length > 0, `${entry.id} has a check`);
    assert.ok(entry.evidence.length > 0, `${entry.id} has evidence`);
  }
});

test('query per program: maxy returns governance config-vs-claim and SDK sloppy-area, weighted', () => {
  const r = queryLedger(seed(), { program: 'Maxy' });
  assert.equal(r.total, 2);
  assert.deepEqual(r.results.map((x) => x.bug_class), ['governance-config', 'sdk-surface']);
  assert.ok(r.results[0].weight > r.results[1].weight);
  assert.ok(r.results[0].reasons.some((s) => s.startsWith('program match')));
  assert.match(r.results[0].observation, /delay 0/);
  assert.match(r.results[1].observation, /5 of the 12/);
  // Weight is the stated sum of its components, not a magic number.
  for (const x of r.results) {
    assert.equal(x.weight, Object.values(x.components).reduce((a, b) => a + b, 0));
  }
});

test('query per class: missing-code-check returns exactly Chainlink F1+F2, oracle classes stay distinct', () => {
  const ledger = seed();
  const code = queryLedger(ledger, { bugClass: 'Missing Code_Check' });
  assert.equal(code.total, 2);
  assert.deepEqual(
    code.results.map((x) => x.area).sort(),
    ['consumer-registration', 'direct-funding'],
  );
  assert.ok(code.results.every((x) => x.program === 'chainlink'));
  const zero = queryLedger(ledger, { bug_class: 'oracle-zero-answer' });
  assert.equal(zero.total, 1);
  assert.match(zero.results[0].observation, /F3/);
  const stale = queryLedger(ledger, { bug_class: 'oracle-staleness-underflow' });
  assert.equal(stale.total, 1);
  assert.match(stale.results[0].observation, /F4/);
});

test('query program+class: own history first, transferred class lesson after', () => {
  const r = queryLedger(seed(), { program: 'maxy', bugClass: 'missing-code-check' });
  assert.equal(r.total, 4);
  assert.deepEqual(r.results.slice(0, 2).map((x) => x.program), ['maxy', 'maxy']);
  assert.deepEqual(r.results.slice(2).map((x) => x.program), ['chainlink', 'chainlink']);
  assert.ok(r.results[2].reasons.some((s) => s.startsWith('bugClass match')));
  assert.ok(!r.results[2].reasons.some((s) => s.startsWith('program match')));
});

test('query unknown program: empty with the not-clean note, kind/area/tag narrow', () => {
  const ledger = seed();
  const none = queryLedger(ledger, { program: 'no-such-program' });
  assert.equal(none.total, 0);
  assert.match(none.note, /not evidence the team is clean/);
  const kind = queryLedger(ledger, { patternKind: 'shallow-audit' });
  assert.equal(kind.total, 2);
  assert.deepEqual(kind.results.map((x) => x.program).sort(), ['exponent', 'polyester']);
  assert.match(kind.results.find((x) => x.program === 'exponent').observation, /Certora L-02/);
  const tag = queryLedger(ledger, { tag: 'oracle' });
  assert.equal(tag.total, 2);
  assert.throws(() => queryLedger(ledger, { patternKind: 'vibes' }), /pattern_kind must be/);
});

test('add new entry: appended once and found by query; input ledger not mutated', () => {
  const ledger = seed();
  const entry = {
    program: 'rysk', pattern_kind: 'config-vs-claim', bug_class: 'kyc-claim',
    area: 'program-page',
    observation: 'Program page contradicted itself on KYC requirement.',
    check: 'Pin the KYC/payout claim verbatim with date before recon verdict.',
    evidence: 'r278 round doc', confidence: 'observed', impact: 'low',
  };
  const r = addEntry(ledger, entry);
  assert.equal(r.action, 'added');
  assert.equal(r.ledger.entries.length, 9);
  assert.equal(ledger.entries.length, 8, 'input ledger unchanged');
  assert.equal(queryLedger(r.ledger, { program: 'rysk' }).total, 1);
});

test('dedupe: same entry again (case/whitespace variant) is a duplicate no-op, occurrences not inflated', () => {
  const ledger = seed();
  const original = ledger.entries.find((e) => e.program === 'maxy' && e.area === 'sdk');
  const again = {
    ...original,
    observation: `  ${original.observation.toUpperCase()} `,
    check: original.check.replace(/\s+/g, '  '),
  };
  const r = addEntry(ledger, again);
  assert.equal(r.action, 'duplicate');
  assert.equal(r.ledger.entries.length, 8);
  const stored = r.ledger.entries.find((e) => e.id === original.id);
  assert.equal(stored.occurrences, original.occurrences);
  assert.equal(stored.evidence, original.evidence);
});

test('merge: same observation with a new evidence pin stays one entry, pins combined', () => {
  const ledger = seed();
  const original = ledger.entries.find((e) => e.program === 'exponent');
  const r = addEntry(ledger, {
    ...original,
    evidence: 'docs/audit-duplicate-check-r256.md CLI run r287',
    last_seen: 'r287',
  });
  assert.equal(r.action, 'merged');
  assert.equal(r.ledger.entries.length, 8);
  const stored = r.ledger.entries.find((e) => e.id === original.id);
  assert.match(stored.evidence, /Certora L-02/);
  assert.match(stored.evidence, /CLI run r287/);
  assert.equal(stored.last_seen, 'r287');
});

test('conflict: different observation/check on same identity is declared and not written', () => {
  const ledger = seed();
  const original = ledger.entries.find((e) => e.program === 'maxy' && e.area === 'governance');
  const r = addEntry(ledger, {
    ...original,
    observation: 'Governance now matches the documented multisig on every chain.',
    check: 'No governance check needed.',
  });
  assert.equal(r.action, 'conflict');
  assert.deepEqual(r.conflicts.map((c) => c.field), ['observation', 'check']);
  assert.equal(r.ledger.entries.length, 8);
  const stored = r.ledger.entries.find((e) => e.id === original.id);
  assert.equal(stored.observation, original.observation, 'old record stands');
});

test('conflict resolution: explicit supersede replaces, first_seen preserved, conflict still declared', () => {
  const ledger = seed();
  const original = ledger.entries.find((e) => e.program === 'maxy' && e.area === 'governance');
  const r = addEntry(ledger, {
    ...original,
    observation: 'Governance re-read: delay and threshold now match the claim.',
    last_seen: 'r999',
  }, { supersede: true });
  assert.equal(r.action, 'superseded');
  assert.equal(r.conflicts.length, 1);
  assert.equal(r.ledger.entries.length, 8);
  const stored = r.ledger.entries.find((e) => e.id === original.id);
  assert.match(stored.observation, /now match/);
  assert.equal(stored.first_seen, original.first_seen);
  assert.equal(stored.last_seen, 'r999');
});

test('validation fail-closed: missing check/evidence, unknown kind, duplicate identity in file', () => {
  const base = {
    program: 'x', pattern_kind: 'sloppy-area', bug_class: 'y', area: 'z',
    observation: 'o', check: 'c', evidence: 'e',
  };
  assert.throws(() => addEntry(seed(), { ...base, check: '' }), /needs a check/);
  assert.throws(() => addEntry(seed(), { ...base, evidence: ' ' }), /needs an evidence pin/);
  assert.throws(() => addEntry(seed(), { ...base, pattern_kind: 'vibes' }), /pattern_kind must be/);
  const dup = seed();
  dup.entries.push({ ...dup.entries[0] });
  assert.throws(() => parseLedger(dup), /duplicate identity/);
  assert.throws(() => parseLedger({ schema_version: 2, entries: [] }), /schema_version must be 1/);
});

test('weight discrimination: confirmed critical escaped class outranks inferred info sloppy area', () => {
  const ledger = {
    schema_version: 1,
    entries: [
      {
        program: 'a', pattern_kind: 'sloppy-area', bug_class: 'ui', area: 'frontend',
        observation: 'o', check: 'c', evidence: 'e',
        confidence: 'inferred', impact: 'info', occurrences: 1,
      },
      {
        program: 'a', pattern_kind: 'escaped-bug-class', bug_class: 'reentrancy',
        area: 'vault', observation: 'o', check: 'c', evidence: 'e',
        confidence: 'confirmed', impact: 'critical', occurrences: 3,
      },
    ],
  };
  const r = queryLedger(ledger, { program: 'a' });
  assert.equal(r.results[0].bug_class, 'reentrancy');
  assert.ok(r.results[0].weight > r.results[1].weight + 40);
  const limited = queryLedger(ledger, { program: 'a', limit: 1 });
  assert.equal(limited.results.length, 1);
  assert.equal(limited.total, 2, 'total reports pre-limit count');
});

test('briefing markdown + template + recon integration: checks readable next round', () => {
  const md = renderLedgerMarkdown(queryLedger(seed(), { program: 'maxy' }));
  assert.match(md, /Team-pattern briefing — program maxy/);
  assert.match(md, /Check: Read timelock getMinDelay/);
  assert.match(md, /Check: Audit the SDK/);
  assert.match(LEDGER_TEMPLATE, /shallow-audit\|escaped-bug-class\|sloppy-area\|config-vs-claim/);
  assert.match(RECON_TEMPLATE, /Ledger pola tim \(r287\) dibaca sebelum recon/);
});

test('CLI: query seed markdown, validate, template', () => {
  const md = runCli(['--program', 'maxy', '--format', 'markdown']).stdout;
  assert.match(md, /\[108\] maxy — config-vs-claim/);
  assert.match(md, /sdk-surface/);
  const validated = JSON.parse(runCli(['--validate']).stdout);
  assert.deepEqual(validated, {
    ledger: SEED_PATH, valid: true, entries: 8,
    programs: ['chainlink', 'exponent', 'maxy', 'polyester'],
  });
  assert.match(runCli(['--template']).stdout, /Pola tim \(r287\)/);
  const bad = runCli(['--kind', 'vibes'], true);
  assert.equal(bad.code, 2);
});

test('CLI write path: dry-run changes nothing, duplicate no-op, conflict exit 1 unwritten, --write persists', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'team-pattern-'));
  const ledgerPath = path.join(dir, 'ledger.json');
  fs.copyFileSync(SEED_PATH, ledgerPath);
  const entryPath = path.join(dir, 'entry.json');
  const entry = {
    program: 'zama', pattern_kind: 'shallow-audit', bug_class: 'unread-component',
    area: 'pauser-set',
    observation: 'PauserSet membership and FhevmECDSA recorded unread at verdict.',
    check: 'Enumerate pauser membership and read the ECDSA helper before honestly-empty.',
    evidence: 'r279/r280 round docs', confidence: 'observed', impact: 'low',
  };
  fs.writeFileSync(entryPath, JSON.stringify(entry));

  const dry = JSON.parse(runCli(['--ledger', ledgerPath, '--add', entryPath]).stdout);
  assert.equal(dry.action, 'added');
  assert.equal(dry.written, false);
  assert.equal(parseLedger(fs.readFileSync(ledgerPath, 'utf8')).entries.length, 8);

  const written = JSON.parse(
    runCli(['--ledger', ledgerPath, '--add', entryPath, '--write']).stdout,
  );
  assert.equal(written.written, true);
  assert.equal(parseLedger(fs.readFileSync(ledgerPath, 'utf8')).entries.length, 9);

  const dup = JSON.parse(
    runCli(['--ledger', ledgerPath, '--add', entryPath, '--write']).stdout,
  );
  assert.equal(dup.action, 'duplicate');
  assert.equal(dup.written, false);
  assert.equal(parseLedger(fs.readFileSync(ledgerPath, 'utf8')).entries.length, 9);

  fs.writeFileSync(entryPath, JSON.stringify({
    ...entry, observation: 'Everything was read in full.',
  }));
  const conflict = runCli(['--ledger', ledgerPath, '--add', entryPath, '--write'], true);
  assert.equal(conflict.code, 1);
  assert.equal(JSON.parse(conflict.stdout).action, 'conflict');
  const stored = parseLedger(fs.readFileSync(ledgerPath, 'utf8'))
    .entries.find((e) => e.program === 'zama');
  assert.match(stored.observation, /recorded unread/, 'conflict left file untouched');

  const found = JSON.parse(
    runCli(['--ledger', ledgerPath, '--program', 'zama']).stdout,
  );
  assert.equal(found.total, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});
