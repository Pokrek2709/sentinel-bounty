require('./freeze-gate.cjs').freezeGate('fork-poc.cjs'); // r324 emergency-stop freeze
// Fork-PoC helper (round 147, fork-based PoC capability).
//
// Thin wrapper around a local Anvil fork + `forge test --fork-url`.
// It validates the fork configuration, prints the exact commands
// (dry-run is the default), and with --run executes them while
// capturing output. It NEVER signs or sends a mainnet transaction:
// everything runs against a local fork node on 127.0.0.1, and the
// only outbound traffic is the fork node's read-only fetch of the
// latest mainnet state through the pinned egress proxy.
//
// Hard limits (enforced, not documented wishes):
//   - RPC allowlist: ONLY https://ethereum.publicnode.com (the one
//     endpoint that responded through the proxy in round 146).
//     Any other RPC URL is refused.
//   - Mode: latest block only. A pinned block (--block) is refused:
//     publicnode returns HTTP 403 for archive reads ("Archive
//     requests require a personal token..."), measured in round 146.
//   - Proxy: HTTPS_PROXY must be set and point at
//     hatch-egress-proxy:3128 (userinfo, if present, is tolerated
//     but never printed — it may carry credentials).
//   - EVM only: the fork is an Anvil mainnet fork. Non-EVM devnets
//     are out of scope (see docs/fork-poc-v1.md).
//
// Usage:
//   node scripts/fork-poc.cjs [--rpc-url <url>] [--port <n>]
//       [--test <path>] [--match-test <name>] [--remappings <prefix=path>]
//       [--run]
//   node scripts/fork-poc.cjs --help
//
// Exit code: 0 success (dry-run printed, or --run tests passed),
// 1 validation failure or a failed fork/test run, 2 usage error.
//
// The pure logic (validation, command construction) is exported for
// tests/fork-poc.test.js. Tests are offline: no network, no
// subprocess, no fixture files.
'use strict';

const childProcess = require('node:child_process');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

// ---------------------------------------------------------------------------
// Pinned configuration (measured in round 146)
// ---------------------------------------------------------------------------

// The only public RPC that responded through the egress proxy in
// round 146 (477 ms, block 26541576). Four others timed out
// (llamarpc, ankr, cloudflare-eth, drpc). Do not silently fall back
// to an untested endpoint.
const ALLOWED_RPC_URL = 'https://ethereum.publicnode.com';

// Egress proxy host/port. The full HTTPS_PROXY value may carry
// userinfo (credentials); only host and port are ever compared or
// printed, never the value itself.
const PINNED_PROXY_HOST = 'hatch-egress-proxy';
const PINNED_PROXY_PORT = 3128;

const DEFAULT_PORT = 8545;
const FOUNDRY_BIN_DIR = path.join(os.homedir(), '.foundry', 'bin');
const ANVIL_BIN = path.join(FOUNDRY_BIN_DIR, 'anvil');
const FORGE_BIN = path.join(FOUNDRY_BIN_DIR, 'forge');

// ---------------------------------------------------------------------------
// Proxy environment validation
// ---------------------------------------------------------------------------

// Parse a proxy URL and return { host, port } or null when unparseable.
// Only host and port are returned; userinfo is deliberately dropped.
function parseProxyEndpoint(proxyValue) {
  if (typeof proxyValue !== 'string' || proxyValue.trim() === '') return null;
  let url;
  try {
    url = new URL(proxyValue.trim());
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (!url.hostname) return null;
  const port = url.port === '' ? (url.protocol === 'https:' ? 443 : 80)
    : Number(url.port);
  if (!Number.isInteger(port) || port <= 0) return null;
  return { host: url.hostname, port };
}

// The proxy env is valid only when it points at the pinned egress
// proxy. Returns { ok: true } or { ok: false, error }.
function validateProxyEnv(env) {
  const value = env && (env.HTTPS_PROXY || env.https_proxy);
  if (typeof value !== 'string' || value.trim() === '') {
    return {
      ok: false,
      error: 'HTTPS_PROXY is not set; export HTTPS_PROXY=http://hatch-egress-proxy:3128 first',
    };
  }
  const endpoint = parseProxyEndpoint(value);
  if (endpoint === null) {
    return { ok: false, error: 'HTTPS_PROXY is not a parseable http(s) URL' };
  }
  if (endpoint.host !== PINNED_PROXY_HOST || endpoint.port !== PINNED_PROXY_PORT) {
    return {
      ok: false,
      error: `HTTPS_PROXY must point at ${PINNED_PROXY_HOST}:${PINNED_PROXY_PORT} `
        + `(got ${endpoint.host}:${endpoint.port})`,
    };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// Fork configuration validation
// ---------------------------------------------------------------------------

// Validate a fork configuration. `config` fields:
//   rpcUrl  — the fork source RPC (default: ALLOWED_RPC_URL)
//   block   — MUST be absent/null: latest-block mode only. Any value
//             (including 0) is a pinned-block request and is refused.
//   port    — local fork-node port (default 8545)
//   test    — forge --match-path value (optional, no default)
//   matchTest — forge --match-test value (optional)
//   remappings — forge --remappings values (optional array; each
//             must be a non-empty "prefix=path" string). Needed when
//             the test imports a library the project does not list
//             in foundry.toml (the round-147 PoC needs
//             "forge-std/=/tmp/forge-std/src/").
//   env     — environment object for the proxy check (default process.env)
// Returns { ok: true, config } or { ok: false, errors: [...] }.
// The returned config is normalized (defaults filled in) on success.
function validateForkConfig(input = {}) {
  const errors = [];
  const config = {
    rpcUrl: input.rpcUrl === undefined ? ALLOWED_RPC_URL : input.rpcUrl,
    block: input.block === undefined ? null : input.block,
    port: input.port === undefined ? DEFAULT_PORT : input.port,
    test: input.test === undefined ? null : input.test,
    matchTest: input.matchTest === undefined ? null : input.matchTest,
    remappings: input.remappings === undefined ? [] : input.remappings,
  };

  if (typeof config.rpcUrl !== 'string' || config.rpcUrl !== ALLOWED_RPC_URL) {
    errors.push(
      `rpc-url must be exactly ${ALLOWED_RPC_URL} (round-146 allowlist: `
      + 'the only public RPC that responded through the egress proxy); '
      + `got ${JSON.stringify(config.rpcUrl)}`,
    );
  }

  // Latest-block mode only. publicnode refuses pinned-block reads
  // with HTTP 403 ("Archive requests require a personal token..."),
  // measured in round 146 — so a pinned block is refused here
  // instead of failing halfway through a fork run.
  if (config.block !== null) {
    errors.push(
      `pinned block ${JSON.stringify(config.block)} refused: fork mode is `
      + 'latest-block only (archive reads need a personal-token RPC, '
      + 'which is not provisioned; publicnode returns HTTP 403)',
    );
  }

  if (!Number.isInteger(config.port) || config.port < 1 || config.port > 65535) {
    errors.push(`port must be an integer 1-65535; got ${JSON.stringify(config.port)}`);
  }

  if (config.test !== null && (typeof config.test !== 'string' || config.test.trim() === '')) {
    errors.push('test path must be a non-empty string when given');
  }
  if (config.matchTest !== null
    && (typeof config.matchTest !== 'string' || config.matchTest.trim() === '')) {
    errors.push('match-test must be a non-empty string when given');
  }

  if (!Array.isArray(config.remappings)) {
    errors.push(`remappings must be an array; got ${JSON.stringify(config.remappings)}`);
  } else {
    for (const mapping of config.remappings) {
      if (typeof mapping !== 'string' || mapping.trim() === '' || !mapping.includes('=')) {
        errors.push(`each remapping must be a non-empty "prefix=path" string; got ${JSON.stringify(mapping)}`);
      }
    }
  }

  const proxy = validateProxyEnv(input.env === undefined ? process.env : input.env);
  if (!proxy.ok) errors.push(proxy.error);

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, config };
}

// ---------------------------------------------------------------------------
// Command construction (pure; these argv arrays are what --run executes)
// ---------------------------------------------------------------------------

// anvil as a fork node: serves the fork on 127.0.0.1 only, so the
// forked state is never exposed beyond this machine. No --fork-block-number:
// latest block, by design (see validateForkConfig).
function buildAnvilCommand(config) {
  return [
    ANVIL_BIN,
    '--fork-url', config.rpcUrl,
    '--port', String(config.port),
    '--host', '127.0.0.1',
  ];
}

// forge test against the LOCAL fork node (never the public RPC
// directly): the test's RPC calls hit 127.0.0.1, Anvil answers from
// its forked state and fetches missing state from the allowlisted
// RPC through the proxy. No private key, no --broadcast, no
// --send: a fork test cannot sign or send a mainnet transaction.
function buildForgeTestCommand(config) {
  const cmd = [
    FORGE_BIN,
    'test',
    '--fork-url', `http://127.0.0.1:${config.port}`,
  ];
  if (config.test) cmd.push('--match-path', config.test);
  if (config.matchTest) cmd.push('--match-test', config.matchTest);
  for (const mapping of config.remappings || []) cmd.push('--remappings', mapping);
  return cmd;
}

// The two commands, in run order, as printable strings. The proxy
// value is never included: both tools read HTTPS_PROXY from the
// environment, and the value may carry credentials.
function describeCommands(config) {
  return {
    anvil: buildAnvilCommand(config).join(' '),
    forgeTest: buildForgeTestCommand(config).join(' '),
    forkRpc: `http://127.0.0.1:${config.port}`,
  };
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function printUsage() {
  process.stdout.write(
    'usage: node scripts/fork-poc.cjs [--rpc-url <url>] [--port <n>]\n'
    + '           [--test <path>] [--match-test <name>]\n'
    + '           [--remappings <prefix=path>] [--run]\n'
    + '\n'
    + 'Dry-run (default): validate the fork configuration and print the\n'
    + 'exact anvil + forge commands. --run executes them: starts the\n'
    + 'local anvil fork node, runs forge test against it, stops anvil.\n'
    + '\n'
    + `  --rpc-url   fork source RPC; must be exactly ${ALLOWED_RPC_URL}\n`
    + '  --port      local fork-node port (default 8545)\n'
    + '  --block     REFUSED: latest-block mode only (archive RPC 403)\n'
    + '  --test      forge --match-path value (test file to run)\n'
    + '  --match-test  forge --match-test value (test name filter)\n'
    + '  --remappings  forge --remappings value, repeatable; each must be\n'
    + '              "prefix=path" (e.g. forge-std/=/tmp/forge-std/src/)\n'
    + '  --run       execute instead of dry-run\n'
    + '\n'
    + 'Requires HTTPS_PROXY=http://hatch-egress-proxy:3128 in the\n'
    + 'environment. Never signs or sends a mainnet transaction.\n',
  );
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') out.help = true;
    else if (arg === '--run') out.run = true;
    else if (arg === '--rpc-url') { out.rpcUrl = argv[i + 1]; i += 1; }
    else if (arg === '--port') { out.port = argv[i + 1]; i += 1; }
    else if (arg === '--block') { out.block = argv[i + 1]; i += 1; }
    else if (arg === '--test') { out.test = argv[i + 1]; i += 1; }
    else if (arg === '--match-test') { out.matchTest = argv[i + 1]; i += 1; }
    else if (arg === '--remappings') {
      if (out.remappings === undefined) out.remappings = [];
      out.remappings.push(argv[i + 1]);
      i += 1;
    }
    else if (arg.startsWith('--')) { if (out.unknown === undefined) out.unknown = arg; }
    else if (out.unknown === undefined) out.unknown = arg;
  }
  return out;
}

// Wait until something accepts TCP on 127.0.0.1:port, or time out.
// Resolves true on connect, false on timeout.
function waitForPort(port, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve) => {
    const attempt = () => {
      const socket = net.connect({ host: '127.0.0.1', port });
      socket.once('connect', () => {
        socket.destroy();
        resolve(true);
      });
      socket.once('error', () => {
        socket.destroy();
        if (Date.now() >= deadline) resolve(false);
        else setTimeout(attempt, 250);
      });
    };
    attempt();
  });
}

// --run: start anvil, wait for the fork node, run forge test against
// it, stop anvil. Returns a process exit code (0 = forge tests
// passed). All child output is forwarded to this process's stdio so
// the run is fully visible; nothing is swallowed.
async function runFork(config) {
  const anvilCmd = buildAnvilCommand(config);
  const forgeCmd = buildForgeTestCommand(config);
  const anvil = childProcess.spawn(anvilCmd[0], anvilCmd.slice(1), {
    stdio: ['ignore', 'inherit', 'inherit'],
    env: process.env,
  });
  const stopAnvil = () => {
    if (!anvil.killed) anvil.kill('SIGTERM');
  };
  process.on('SIGINT', stopAnvil);
  process.on('SIGTERM', stopAnvil);
  try {
    const ready = await waitForPort(config.port, 60000);
    if (!ready) {
      process.stderr.write(`anvil did not start listening on 127.0.0.1:${config.port} within 60 s\n`);
      return 1;
    }
    const result = childProcess.spawnSync(forgeCmd[0], forgeCmd.slice(1), {
      stdio: 'inherit',
      env: process.env,
    });
    if (result.error) {
      process.stderr.write(`forge test failed to start: ${result.error.message}\n`);
      return 1;
    }
    return result.status === null ? 1 : result.status;
  } finally {
    stopAnvil();
  }
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    printUsage();
    return;
  }
  if (args.unknown !== undefined) {
    process.stderr.write(`unknown argument: ${args.unknown}\n`);
    printUsage();
    process.exitCode = 2;
    return;
  }
  const port = args.port === undefined ? undefined : Number(args.port);
  if (args.port !== undefined && (!Number.isInteger(port) || String(port) !== args.port.trim())) {
    process.stderr.write(`--port must be an integer; got ${JSON.stringify(args.port)}\n`);
    process.exitCode = 2;
    return;
  }
  const validation = validateForkConfig({
    rpcUrl: args.rpcUrl,
    block: args.block === undefined ? undefined : args.block,
    port,
    test: args.test,
    matchTest: args.matchTest,
    remappings: args.remappings,
  });
  if (!validation.ok) {
    for (const error of validation.errors) process.stderr.write(`error: ${error}\n`);
    process.exitCode = 1;
    return;
  }
  const { config } = validation;
  const commands = describeCommands(config);
  process.stdout.write(`fork RPC (allowlisted): ${ALLOWED_RPC_URL}\n`);
  process.stdout.write(`local fork node:          ${commands.forkRpc}\n`);
  process.stdout.write(`anvil:  ${commands.anvil}\n`);
  process.stdout.write(`forge:  ${commands.forgeTest}\n`);
  if (!args.run) {
    process.stdout.write('dry-run: pass --run to execute (starts anvil, runs forge test, stops anvil)\n');
    return;
  }
  runFork(config).then((code) => {
    process.exitCode = code;
  }).catch((error) => {
    process.stderr.write(`fork run failed: ${error.message}\n`);
    process.exitCode = 1;
  });
}

if (require.main === module) main();

module.exports = {
  ALLOWED_RPC_URL,
  PINNED_PROXY_HOST,
  PINNED_PROXY_PORT,
  DEFAULT_PORT,
  FOUNDRY_BIN_DIR,
  ANVIL_BIN,
  FORGE_BIN,
  parseProxyEndpoint,
  validateProxyEnv,
  validateForkConfig,
  buildAnvilCommand,
  buildForgeTestCommand,
  describeCommands,
  parseArgs,
};
