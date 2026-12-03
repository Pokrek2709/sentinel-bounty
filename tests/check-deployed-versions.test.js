// Round 178 — check-deployed-versions helper tests.
//
// The helper reads version() from deployed proxies through read-only
// cast call and compares each with the audit pin's source version.
// Tests are offline: no network, no subprocess — only the pure
// functions (validation, command construction, output parsing,
// comparison) are exercised, following tests/fork-poc.test.js.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const helper = require('../scripts/check-deployed-versions.cjs');

const ENV = { HTTPS_PROXY: 'http://hatch-egress-proxy:3128' };

function validInput(overrides = {}) {
  return {
    rpcUrl: 'https://ethereum.publicnode.com',
    pin: 'op-contracts/v9.0.0',
    proxies: [
      {
        name: 'OptimismPortal2',
        address: '0x49048044D57e1C92A77f79988d21Fa8fAF74E97e',
        expectedVersion: '6.1.0',
      },
      {
        name: 'SystemConfig',
        address: '0x73a79Fab69143498Ed3712e519A88a918e1f4072',
        expectedVersion: '4.3.0',
      },
    ],
    env: ENV,
    ...overrides,
  };
}

test('check-deployed-versions: a valid config validates (round 178)', () => {
  const result = helper.validateConfig(validInput());
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.equal(result.config.rpcUrl, 'https://ethereum.publicnode.com');
  assert.equal(result.config.pin, 'op-contracts/v9.0.0');
  assert.equal(result.config.proxies.length, 2);
});

test('check-deployed-versions: the Base RPC is allowlisted for L2 reads (round 178)', () => {
  const result = helper.validateConfig(validInput({ rpcUrl: 'https://mainnet.base.org' }));
  assert.equal(result.ok, true, JSON.stringify(result.errors));
});

test('check-deployed-versions: a non-allowlisted RPC is refused (round 178)', () => {
  const result = helper.validateConfig(validInput({ rpcUrl: 'https://rpc.ankr.com/eth' }));
  assert.equal(result.ok, false);
  assert.match(result.errors.join('; '), /rpc-url must be one of/);
});

test('check-deployed-versions: a missing pin is refused (round 178)', () => {
  const result = helper.validateConfig(validInput({ pin: undefined }));
  assert.equal(result.ok, false);
  assert.match(result.errors.join('; '), /pin must be a non-empty string/);
});

test('check-deployed-versions: empty proxies are refused (round 178)', () => {
  const result = helper.validateConfig(validInput({ proxies: [] }));
  assert.equal(result.ok, false);
  assert.match(result.errors.join('; '), /proxies must be a non-empty array/);
});

test('check-deployed-versions: a malformed address is refused (round 178)', () => {
  const input = validInput();
  input.proxies = [{ name: 'X', address: '0x1234', expectedVersion: '1.0.0' }];
  const result = helper.validateConfig(input);
  assert.equal(result.ok, false);
  assert.match(result.errors.join('; '), /0x \+ 40 hex/);
});

test('check-deployed-versions: a duplicate proxy name is refused (round 178)', () => {
  const input = validInput();
  input.proxies = [
    { name: 'X', address: '0x49048044D57e1C92A77f79988d21Fa8fAF74E97e', expectedVersion: '1.0.0' },
    { name: 'X', address: '0x73a79Fab69143498Ed3712e519A88a918e1f4072', expectedVersion: '2.0.0' },
  ];
  const result = helper.validateConfig(input);
  assert.equal(result.ok, false);
  assert.match(result.errors.join('; '), /duplicate proxy name/);
});

test('check-deployed-versions: a missing HTTPS_PROXY is refused (round 178)', () => {
  const result = helper.validateConfig(validInput({ env: {} }));
  assert.equal(result.ok, false);
  assert.match(result.errors.join('; '), /HTTPS_PROXY is not set/);
});

test('check-deployed-versions: a wrong proxy host is refused (round 178)', () => {
  const result = helper.validateConfig(validInput({ env: { HTTPS_PROXY: 'http://proxy.example.com:8080' } }));
  assert.equal(result.ok, false);
  assert.match(result.errors.join('; '), /must point at hatch-egress-proxy:3128/);
});

test('check-deployed-versions: commands are block-number first, then one read-only version() call per proxy (round 178)', () => {
  const { config } = helper.validateConfig(validInput());
  const commands = helper.buildCommands(config);
  assert.equal(commands.length, 3);
  assert.deepEqual(commands[0].slice(1), ['block-number', '--rpc-url', 'https://ethereum.publicnode.com']);
  assert.deepEqual(commands[1].slice(1), [
    'call', '0x49048044D57e1C92A77f79988d21Fa8fAF74E97e', 'version()(string)',
    '--rpc-url', 'https://ethereum.publicnode.com',
  ]);
  assert.deepEqual(commands[2].slice(1), [
    'call', '0x73a79Fab69143498Ed3712e519A88a918e1f4072', 'version()(string)',
    '--rpc-url', 'https://ethereum.publicnode.com',
  ]);
  // Read-only by construction: no send, no --block anywhere.
  const joined = commands.map((c) => c.join(' ')).join('\n');
  assert.doesNotMatch(joined, /\bsend\b/);
  assert.doesNotMatch(joined, /--block/);
});

test('check-deployed-versions: parseVersionOutput strips quotes and blanks (round 178)', () => {
  assert.equal(helper.parseVersionOutput('"6.0.1"\n'), '6.0.1');
  assert.equal(helper.parseVersionOutput('6.0.1\n'), '6.0.1');
  assert.equal(helper.parseVersionOutput(''), null);
  assert.equal(helper.parseVersionOutput('  \n'), null);
  assert.equal(helper.parseVersionOutput('0x'), null);
  assert.equal(helper.parseVersionOutput(null), null);
});

test('check-deployed-versions: compareVersion reports match, mismatch, and unread (round 178)', () => {
  assert.deepEqual(helper.compareVersion('6.1.0', '6.1.0'), { verdict: 'match', deployed: '6.1.0' });
  assert.deepEqual(helper.compareVersion('6.1.0', '6.0.1'), { verdict: 'mismatch', deployed: '6.0.1' });
  assert.deepEqual(helper.compareVersion('6.1.0', null), { verdict: 'unread', deployed: null });
  assert.deepEqual(helper.compareVersion('6.1.0', ''), { verdict: 'unread', deployed: null });
});

test('check-deployed-versions: compareRun reproduces the round-178 mismatch table (round 178)', () => {
  const { config } = helper.validateConfig(validInput());
  const rows = helper.compareRun(config, {
    OptimismPortal2: '6.0.1',
    SystemConfig: null,
  });
  assert.equal(rows.length, 2);
  assert.equal(rows[0].verdict, 'mismatch');
  assert.equal(rows[0].deployed, '6.0.1');
  assert.equal(rows[1].verdict, 'unread');
  assert.equal(rows[1].deployed, null);
  const table = helper.renderTable(config.pin, config.rpcUrl, 26551599, rows);
  assert.match(table, /1 mismatch\(es\), 1 unread/);
  assert.match(table, /audit the deployed versions/);
});

test('check-deployed-versions: parseArgs accepts --config and --run, rejects unknowns (round 178)', () => {
  assert.deepEqual(helper.parseArgs(['--config', 'c.json', '--run']), { configPath: 'c.json', run: true });
  assert.deepEqual(helper.parseArgs(['--help']), { help: true });
  assert.equal(helper.parseArgs(['--bogus']).unknown, '--bogus');
  assert.equal(helper.parseArgs(['stray']).unknown, 'stray');
});
