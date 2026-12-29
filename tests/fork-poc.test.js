'use strict';

// Tests for scripts/fork-poc.cjs (round 147, fork-based PoC).
//
// Offline only: the pure logic is exercised with literal inputs —
// no network, no RPC, no subprocess, no fixture files. The --run
// path (spawning anvil + forge) is deliberately NOT tested here:
// it needs a live RPC through the proxy, which the suite never
// touches. Its commands are tested as constructed argv arrays.

const assert = require('node:assert/strict');
const test = require('node:test');

const {
  ALLOWED_RPC_URL,
  PINNED_PROXY_HOST,
  PINNED_PROXY_PORT,
  DEFAULT_PORT,
  parseProxyEndpoint,
  validateProxyEnv,
  validateForkConfig,
  buildAnvilCommand,
  buildForgeTestCommand,
  describeCommands,
  parseArgs,
} = require('../scripts/fork-poc.cjs');

// The pinned proxy env value, with and without userinfo. The
// userinfo form is what the VM actually exports; the helper must
// accept it without ever echoing the credential part.
const PROXY_PLAIN = 'http://hatch-egress-proxy:3128';
const PROXY_WITH_AUTH = 'http://user:s3cret@hatch-egress-proxy:3128';

function envWithProxy(value) {
  return value === undefined ? {} : { HTTPS_PROXY: value };
}

test('allowlist: exactly one RPC is allowed', () => {
  assert.equal(ALLOWED_RPC_URL, 'https://ethereum.publicnode.com');
  assert.equal(PINNED_PROXY_HOST, 'hatch-egress-proxy');
  assert.equal(PINNED_PROXY_PORT, 3128);
  assert.equal(DEFAULT_PORT, 8545);
});

test('parseProxyEndpoint accepts the pinned proxy, with or without userinfo', () => {
  assert.deepEqual(parseProxyEndpoint(PROXY_PLAIN), { host: 'hatch-egress-proxy', port: 3128 });
  assert.deepEqual(parseProxyEndpoint(PROXY_WITH_AUTH), { host: 'hatch-egress-proxy', port: 3128 });
  // Userinfo is dropped from the parsed result, never surfaced.
  assert.equal(JSON.stringify(parseProxyEndpoint(PROXY_WITH_AUTH)).includes('s3cret'), false);
});

test('parseProxyEndpoint rejects garbage', () => {
  assert.equal(parseProxyEndpoint(''), null);
  assert.equal(parseProxyEndpoint(undefined), null);
  assert.equal(parseProxyEndpoint('not a url'), null);
  assert.equal(parseProxyEndpoint('ftp://hatch-egress-proxy:3128'), null);
  assert.equal(parseProxyEndpoint('http://:3128'), null);
});

test('validateProxyEnv requires the pinned proxy', () => {
  assert.equal(validateProxyEnv(envWithProxy(PROXY_PLAIN)).ok, true);
  assert.equal(validateProxyEnv(envWithProxy(PROXY_WITH_AUTH)).ok, true);

  const missing = validateProxyEnv(envWithProxy(undefined));
  assert.equal(missing.ok, false);
  assert.match(missing.error, /HTTPS_PROXY is not set/);

  const wrongHost = validateProxyEnv(envWithProxy('http://proxy.example.com:3128'));
  assert.equal(wrongHost.ok, false);
  assert.match(wrongHost.error, /must point at hatch-egress-proxy:3128/);
  assert.match(wrongHost.error, /proxy\.example\.com:3128/);

  const wrongPort = validateProxyEnv(envWithProxy('http://hatch-egress-proxy:8080'));
  assert.equal(wrongPort.ok, false);
  assert.match(wrongPort.error, /hatch-egress-proxy:8080/);
});

test('validateForkConfig accepts the default configuration', () => {
  const result = validateForkConfig({ env: envWithProxy(PROXY_PLAIN) });
  assert.equal(result.ok, true);
  assert.equal(result.config.rpcUrl, ALLOWED_RPC_URL);
  assert.equal(result.config.block, null);
  assert.equal(result.config.port, 8545);
  assert.equal(result.config.test, null);
  assert.equal(result.config.matchTest, null);
});

test('validateForkConfig accepts remappings, defaulting to an empty list', () => {
  const def = validateForkConfig({ env: envWithProxy(PROXY_PLAIN) });
  assert.deepEqual(def.config.remappings, []);

  const one = validateForkConfig({
    env: envWithProxy(PROXY_PLAIN),
    remappings: ['forge-std/=/tmp/forge-std/src/'],
  });
  assert.equal(one.ok, true);
  assert.deepEqual(one.config.remappings, ['forge-std/=/tmp/forge-std/src/']);

  const two = validateForkConfig({
    env: envWithProxy(PROXY_PLAIN),
    remappings: ['a/=x/', 'b/=y/'],
  });
  assert.equal(two.ok, true);
  assert.deepEqual(two.config.remappings, ['a/=x/', 'b/=y/']);
});

test('validateForkConfig rejects bad remappings', () => {
  assert.equal(validateForkConfig({
    env: envWithProxy(PROXY_PLAIN), remappings: [''],
  }).ok, false);
  assert.equal(validateForkConfig({
    env: envWithProxy(PROXY_PLAIN), remappings: ['no-equals-here'],
  }).ok, false);
  assert.equal(validateForkConfig({
    env: envWithProxy(PROXY_PLAIN), remappings: ['forge-std/=/tmp/forge-std/src/', ''],
  }).ok, false);
  assert.equal(validateForkConfig({
    env: envWithProxy(PROXY_PLAIN), remappings: 'forge-std/=/tmp/',
  }).ok, false);
  assert.equal(validateForkConfig({
    env: envWithProxy(PROXY_PLAIN), remappings: [42],
  }).ok, false);
});

test('buildForgeTestCommand appends remappings in order', () => {
  const { config } = validateForkConfig({
    env: envWithProxy(PROXY_PLAIN),
    test: 'contracts/test/O1ReentrancyPoC.t.sol',
    remappings: ['forge-std/=/tmp/forge-std/src/'],
  });
  assert.deepEqual(buildForgeTestCommand(config).slice(1), [
    'test',
    '--fork-url', 'http://127.0.0.1:8545',
    '--match-path', 'contracts/test/O1ReentrancyPoC.t.sol',
    '--remappings', 'forge-std/=/tmp/forge-std/src/',
  ]);
});

test('parseArgs collects repeated --remappings', () => {
  const parsed = parseArgs(['--remappings', 'a/=x/', '--remappings', 'b/=y/']);
  assert.deepEqual(parsed.remappings, ['a/=x/', 'b/=y/']);
  assert.equal(parseArgs([]).remappings, undefined);
});

test('validateForkConfig accepts explicit test filters', () => {
  const result = validateForkConfig({
    env: envWithProxy(PROXY_PLAIN),
    port: 9545,
    test: 'test/O1ReentrancyPoC.t.sol',
    matchTest: 'testAttack',
  });
  assert.equal(result.ok, true);
  assert.equal(result.config.port, 9545);
  assert.equal(result.config.test, 'test/O1ReentrancyPoC.t.sol');
  assert.equal(result.config.matchTest, 'testAttack');
});

test('validateForkConfig rejects any RPC outside the allowlist', () => {
  const candidates = [
    'https://eth.llamarpc.com',
    'https://rpc.ankr.com/eth',
    'https://cloudflare-eth.com',
    'https://eth.drpc.org',
    'http://ethereum.publicnode.com', // http, not https
    'https://ethereum.publicnode.com/', // trailing slash: not the exact URL
    'https://ethereum.publicnode.com/eth',
    'https://evil-publicnode.com',
    '',
  ];
  for (const rpcUrl of candidates) {
    const result = validateForkConfig({ env: envWithProxy(PROXY_PLAIN), rpcUrl });
    assert.equal(result.ok, false, `expected rejection of ${JSON.stringify(rpcUrl)}`);
    assert.match(result.errors.join('\n'), /allowlist/);
  }
});

test('validateForkConfig rejects any pinned block (archive reads are 403)', () => {
  for (const block of ['26541576', '26428631', '0', 26541576]) {
    const result = validateForkConfig({ env: envWithProxy(PROXY_PLAIN), block });
    assert.equal(result.ok, false, `expected rejection of block ${JSON.stringify(block)}`);
    assert.match(result.errors.join('\n'), /latest-block only/);
    assert.match(result.errors.join('\n'), /403/);
  }
});

test('validateForkConfig rejects a missing or wrong proxy', () => {
  const missing = validateForkConfig({ env: {} });
  assert.equal(missing.ok, false);
  assert.match(missing.errors.join('\n'), /HTTPS_PROXY/);

  const wrong = validateForkConfig({ env: envWithProxy('http://localhost:3128') });
  assert.equal(wrong.ok, false);
  assert.match(wrong.errors.join('\n'), /must point at hatch-egress-proxy:3128/);
});

test('validateForkConfig rejects bad ports and empty filters', () => {
  const badPorts = [0, 65536, -1, 1.5, '8545', NaN];
  for (const port of badPorts) {
    const result = validateForkConfig({ env: envWithProxy(PROXY_PLAIN), port });
    assert.equal(result.ok, false, `expected rejection of port ${JSON.stringify(port)}`);
  }
  assert.equal(validateForkConfig({ env: envWithProxy(PROXY_PLAIN), test: '' }).ok, false);
  assert.equal(validateForkConfig({ env: envWithProxy(PROXY_PLAIN), test: '   ' }).ok, false);
  assert.equal(validateForkConfig({ env: envWithProxy(PROXY_PLAIN), matchTest: '' }).ok, false);
});

test('validateForkConfig collects multiple errors at once', () => {
  const result = validateForkConfig({
    env: {},
    rpcUrl: 'https://eth.llamarpc.com',
    block: '123',
  });
  assert.equal(result.ok, false);
  assert.equal(result.errors.length, 3);
  assert.match(result.errors.join('\n'), /allowlist/);
  assert.match(result.errors.join('\n'), /latest-block only/);
  assert.match(result.errors.join('\n'), /HTTPS_PROXY is not set/);
});

test('buildAnvilCommand: fork node on localhost only, latest block, allowlisted RPC', () => {
  const { config } = validateForkConfig({ env: envWithProxy(PROXY_PLAIN), port: 8545 });
  const cmd = buildAnvilCommand(config);
  assert.equal(cmd[0].replace(/\\/g, '/').endsWith('/.foundry/bin/anvil'), true);
  assert.deepEqual(cmd.slice(1), [
    '--fork-url', 'https://ethereum.publicnode.com',
    '--port', '8545',
    '--host', '127.0.0.1',
  ]);
  // No --fork-block-number anywhere: latest block by construction.
  assert.equal(cmd.includes('--fork-block-number'), false);
  // No key, no account flag, nothing that could sign.
  assert.equal(cmd.some((a) => /key|account|mnemonic/i.test(a)), false);
});

test('buildForgeTestCommand: tests hit the LOCAL fork node, never the public RPC', () => {
  const { config } = validateForkConfig({
    env: envWithProxy(PROXY_PLAIN),
    port: 9545,
    test: 'test/O1ReentrancyPoC.t.sol',
    matchTest: 'testAttack',
  });
  const cmd = buildForgeTestCommand(config);
  assert.equal(cmd[0].replace(/\\/g, '/').endsWith('/.foundry/bin/forge'), true);
  assert.deepEqual(cmd.slice(1), [
    'test',
    '--fork-url', 'http://127.0.0.1:9545',
    '--match-path', 'test/O1ReentrancyPoC.t.sol',
    '--match-test', 'testAttack',
  ]);
  // No broadcast/send/private-key flag: a fork test cannot move funds.
  assert.equal(cmd.includes('--broadcast'), false);
  assert.equal(cmd.includes('--send'), false);
  assert.equal(cmd.some((a) => /private-key/i.test(a)), false);
  // The public RPC URL never appears in the forge command.
  assert.equal(cmd.join(' ').includes('publicnode'), false);
});

test('buildForgeTestCommand omits filters when none are given', () => {
  const { config } = validateForkConfig({ env: envWithProxy(PROXY_PLAIN) });
  assert.deepEqual(buildForgeTestCommand(config).slice(1), [
    'test',
    '--fork-url', 'http://127.0.0.1:8545',
  ]);
});

test('describeCommands prints exact, re-runnable commands and never the proxy value', () => {
  const { config } = validateForkConfig({ env: envWithProxy(PROXY_WITH_AUTH) });
  const desc = describeCommands(config);
  assert.equal(desc.forkRpc, 'http://127.0.0.1:8545');
  assert.match(desc.anvil, /^.*anvil --fork-url https:\/\/ethereum\.publicnode\.com --port 8545 --host 127\.0\.0\.1$/);
  assert.match(desc.forgeTest, /^.*forge test --fork-url http:\/\/127\.0\.0\.1:8545$/);
  assert.equal(JSON.stringify(desc).includes('s3cret'), false);
  assert.equal(JSON.stringify(desc).includes('hatch-egress-proxy'), false);
});

test('parseArgs reads flags and flags unknown arguments', () => {
  const parsed = parseArgs(['--rpc-url', 'https://ethereum.publicnode.com', '--port', '9545', '--run']);
  assert.equal(parsed.rpcUrl, 'https://ethereum.publicnode.com');
  assert.equal(parsed.port, '9545');
  assert.equal(parsed.run, true);

  assert.equal(parseArgs(['--block', '26541576']).block, '26541576');
  assert.equal(parseArgs(['--help']).help, true);
  assert.equal(parseArgs(['--bogus']).unknown, '--bogus');
  assert.equal(parseArgs(['--fork-url', 'https://x']).unknown, '--fork-url');
});
