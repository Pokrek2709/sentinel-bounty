require('./freeze-gate.cjs').freezeGate('check-deployed-versions.cjs'); // r324 emergency-stop freeze
// Deployed-version check helper (round 178, scope completeness).
//
// Reads `version()` from each deployed proxy through read-only
// `cast call` and compares it with the version the audit pin's
// source carries. A mismatch means the pin does NOT describe the
// deployed code — the round must audit the deployed per-contract
// versions instead of (or in addition to) the pin.
//
// The motivating case is round 178: the audit pinned
// op-contracts/v9.0.0, but every deployed L1 implementation was
// older (OptimismPortal2 6.0.1 vs 6.1.0, L1StandardBridge 2.8.0 vs
// 2.8.2, L1CrossDomainMessenger 2.11.0 vs 2.13.0, L1ERC721Bridge
// 2.9.0 vs 2.9.1, SystemConfig 3.14.0 vs 4.3.0 — blocks
// 26551599-26551600, recorded in
// docs-archive/coinbase-base-bridge-audit-r178.md). The r178 statements are
// therefore statements about v9.0.0 source, not about deployed code
// line-for-line — a fact the round only established AFTER the audit,
// because no deployed-version check ran at round start. This helper
// makes that check the first step of every Track C round (see
// docs/scope-completeness-v1.md §7).
//
// Hard limits (enforced, not documented wishes — same discipline as
// scripts/fork-poc.cjs):
//   - RPC allowlist: ONLY https://ethereum.publicnode.com (the one
//     endpoint that responded through the proxy in rounds 146/178)
//     and https://mainnet.base.org (attempted for the Base L2
//     predeploy reads in round 178; it did NOT respond through the
//     egress proxy then, so an L2 read failing is an UNREAD row, not
//     a match). Any other RPC URL is refused.
//   - Proxy: HTTPS_PROXY must be set and point at
//     hatch-egress-proxy:3128 (validation reused from fork-poc.cjs;
//     userinfo, if present, is tolerated but never printed).
//   - Read-only: only `cast block-number` and `cast call` with the
//     `version()(string)` signature. No `cast send`, no signing, no
//     state change. Latest block only (no --block flag exists).
//   - Mode: dry-run is the default — validate the config and print
//     the exact cast commands. --run executes them.
//
// Usage:
//   node scripts/check-deployed-versions.cjs --config <file.json> [--run]
//   node scripts/check-deployed-versions.cjs --help
//
// Config file (JSON):
//   {
//     "rpcUrl": "https://ethereum.publicnode.com",
//     "pin": "op-contracts/v9.0.0",
//     "proxies": [
//       { "name": "OptimismPortal2",
//         "address": "0x49048044D57e1C92A77f79988d21Fa8fAF74E97e",
//         "expectedVersion": "6.1.0" }
//     ]
//   }
//
// Exit code: 0 success (dry-run printed, or --run with every version
// matching), 1 validation failure OR any mismatch / unread row in
// --run mode (a mismatch is information, not a script error — the
// round must audit the deployed version), 2 usage error.
//
// The pure logic (validation, command construction, output parsing,
// comparison) is exported for tests/check-deployed-versions.test.js.
// Tests are offline: no network, no subprocess, no fixture files.
'use strict';

const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { validateProxyEnv } = require('./fork-poc.cjs');

// ---------------------------------------------------------------------------
// Pinned configuration (measured in rounds 146/178)
// ---------------------------------------------------------------------------

// The L1 endpoint that responded through the egress proxy in rounds
// 146 (477 ms, block 26541576) and 178 (blocks 26551599-26551600).
// The Base endpoint was attempted for L2 predeploy reads in round
// 178 and did not respond through the proxy — it stays allowlisted
// because it is the L2 endpoint the procedure names, but a failed
// L2 read is reported UNREAD, never treated as a match.
const ALLOWED_RPC_URLS = [
  'https://ethereum.publicnode.com',
  'https://mainnet.base.org',
];

const CAST_BIN = path.join(os.homedir(), '.foundry', 'bin', 'cast');
const VERSION_SIGNATURE = 'version()(string)';

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------

// An Ethereum address: 0x + exactly 40 hex characters.
function isAddress(value) {
  return typeof value === 'string' && /^0x[0-9a-fA-F]{40}$/.test(value);
}

// Validate a deployed-version check configuration. `input` fields:
//   rpcUrl  — the read RPC (default: ALLOWED_RPC_URLS[0])
//   pin     — the audit pin the expected versions come from
//             (e.g. "op-contracts/v9.0.0"; informational, printed
//             with the table; a missing pin is refused — an expected
//             version without a stated source is unverifiable)
//   proxies — non-empty array of { name, address, expectedVersion }
//   env     — environment object for the proxy check (default process.env)
// Returns { ok: true, config } or { ok: false, errors: [...] }.
// The returned config is normalized (defaults filled in) on success.
function validateConfig(input = {}) {
  const errors = [];
  const config = {
    rpcUrl: input.rpcUrl === undefined ? ALLOWED_RPC_URLS[0] : input.rpcUrl,
    pin: input.pin === undefined ? null : input.pin,
    proxies: input.proxies === undefined ? [] : input.proxies,
  };

  if (typeof config.rpcUrl !== 'string' || !ALLOWED_RPC_URLS.includes(config.rpcUrl)) {
    errors.push(
      `rpc-url must be one of ${ALLOWED_RPC_URLS.join(', ')} (round-146/178 allowlist); `
      + `got ${JSON.stringify(config.rpcUrl)}`,
    );
  }

  if (typeof config.pin !== 'string' || config.pin.trim() === '') {
    errors.push('pin must be a non-empty string naming the audit pin the expected versions come from (e.g. "op-contracts/v9.0.0")');
  } else {
    config.pin = config.pin.trim();
  }

  if (!Array.isArray(config.proxies) || config.proxies.length === 0) {
    errors.push('proxies must be a non-empty array of { name, address, expectedVersion }');
  } else {
    const names = new Set();
    for (const proxy of config.proxies) {
      if (!proxy || typeof proxy !== 'object' || Array.isArray(proxy)) {
        errors.push(`each proxy must be an object; got ${JSON.stringify(proxy)}`);
        continue;
      }
      if (typeof proxy.name !== 'string' || proxy.name.trim() === '') {
        errors.push(`each proxy needs a non-empty name; got ${JSON.stringify(proxy)}`);
      } else if (names.has(proxy.name)) {
        errors.push(`duplicate proxy name: ${JSON.stringify(proxy.name)}`);
      } else {
        names.add(proxy.name);
      }
      if (!isAddress(proxy.address)) {
        errors.push(`proxy ${JSON.stringify(proxy.name)}: address must be 0x + 40 hex characters; got ${JSON.stringify(proxy.address)}`);
      }
      if (typeof proxy.expectedVersion !== 'string' || proxy.expectedVersion.trim() === '') {
        errors.push(`proxy ${JSON.stringify(proxy.name)}: expectedVersion must be a non-empty string; got ${JSON.stringify(proxy.expectedVersion)}`);
      }
    }
  }

  const proxyEnv = validateProxyEnv(input.env === undefined ? process.env : input.env);
  if (!proxyEnv.ok) errors.push(proxyEnv.error);

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, config };
}

// ---------------------------------------------------------------------------
// Command construction (pure; these argv arrays are what --run executes)
// ---------------------------------------------------------------------------

// `cast block-number` first, so the table records the block the reads
// were taken at; then one read-only `cast call version()` per proxy.
// No --block flag anywhere: latest block only.
function buildCommands(config) {
  const commands = [
    [CAST_BIN, 'block-number', '--rpc-url', config.rpcUrl],
  ];
  for (const proxy of config.proxies) {
    commands.push([
      CAST_BIN, 'call', proxy.address, VERSION_SIGNATURE, '--rpc-url', config.rpcUrl,
    ]);
  }
  return commands;
}

// The commands, in run order, as printable strings. The proxy value
// is never included: cast reads HTTPS_PROXY from the environment,
// and the value may carry credentials.
function describeCommands(config) {
  return buildCommands(config).map((argv) => argv.join(' '));
}

// ---------------------------------------------------------------------------
// Output parsing and comparison (pure)
// ---------------------------------------------------------------------------

// Parse one `cast call version()` stdout: a string return prints
// with surrounding double quotes (`"6.0.1"`) on cast 1.x; tolerate
// the unquoted form too. Returns the version string, or null when
// the output carries no version (empty output, `0x`, an error
// passthrough) — never throws.
function parseVersionOutput(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed === '0x') return null;
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    const inner = trimmed.slice(1, -1);
    return inner.trim() === '' ? null : inner;
  }
  return trimmed;
}

// Compare one deployed version against its expected version.
// Returns { verdict: 'match' | 'mismatch' | 'unread', deployed } —
// `unread` when the call produced no version (endpoint down, no
// version() on the contract, cast error): it is reported, never
// treated as a match.
function compareVersion(expectedVersion, deployed) {
  if (deployed === null || deployed === undefined || deployed === '') {
    return { verdict: 'unread', deployed: null };
  }
  if (deployed === expectedVersion) return { verdict: 'match', deployed };
  return { verdict: 'mismatch', deployed };
}

// Compare a full run: `results` maps proxy name -> deployed version
// (or null). Returns the rows in config order, each { name, address,
// expectedVersion, deployed, verdict }.
function compareRun(config, results) {
  return config.proxies.map((proxy) => {
    const { verdict, deployed } = compareVersion(
      proxy.expectedVersion,
      results ? results[proxy.name] : null,
    );
    return {
      name: proxy.name,
      address: proxy.address,
      expectedVersion: proxy.expectedVersion,
      deployed,
      verdict,
    };
  });
}

// Render the comparison table (plain text, no addresses shortened —
// a truncated address in a report is an unverifiable address).
function renderTable(pin, rpcUrl, block, rows) {
  const lines = [
    `deployed versions vs pin ${pin} (rpc ${rpcUrl}${block === null ? '' : `, block ${block}`})`,
    `${'contract'.padEnd(24)} ${'expected'.padEnd(10)} ${'deployed'.padEnd(10)} verdict`,
  ];
  for (const row of rows) {
    lines.push(
      `${row.name.padEnd(24)} ${row.expectedVersion.padEnd(10)} `
      + `${(row.deployed === null ? '-' : row.deployed).padEnd(10)} ${row.verdict}`,
    );
  }
  const mismatches = rows.filter((r) => r.verdict === 'mismatch').length;
  const unread = rows.filter((r) => r.verdict === 'unread').length;
  if (mismatches > 0 || unread > 0) {
    lines.push(
      `${mismatches} mismatch(es), ${unread} unread — the pin does NOT describe `
      + 'the deployed code for those contracts; audit the deployed versions.',
    );
  } else {
    lines.push('all versions match the pin.');
  }
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function printUsage() {
  process.stdout.write(
    'usage: node scripts/check-deployed-versions.cjs --config <file.json> [--run]\n'
    + '\n'
    + 'Dry-run (default): validate the config and print the exact cast\n'
    + 'commands. --run executes them (read-only cast call version()\n'
    + 'per proxy, plus cast block-number) and prints the comparison\n'
    + 'table. Exit 0: dry-run ok, or every version matches. Exit 1:\n'
    + 'validation failure, or any mismatch / unread row. Exit 2: usage\n'
    + 'error.\n'
    + '\n'
    + `  --config  JSON config: { rpcUrl, pin, proxies: [{ name, address,\n`
    + '              expectedVersion }] }; rpcUrl must be one of:\n'
    + `              ${ALLOWED_RPC_URLS.join(', ')}\n`
    + '  --run     execute instead of dry-run\n'
    + '\n'
    + 'Requires HTTPS_PROXY=http://hatch-egress-proxy:3128 in the\n'
    + 'environment. Never signs or sends a transaction.\n',
  );
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') out.help = true;
    else if (arg === '--run') out.run = true;
    else if (arg === '--config') { out.configPath = argv[i + 1]; i += 1; }
    else if (arg.startsWith('--')) { if (out.unknown === undefined) out.unknown = arg; }
    else if (out.unknown === undefined) out.unknown = arg;
  }
  return out;
}

// --run: block number first, then one cast call per proxy. Each
// spawn inherits the environment (so cast sees HTTPS_PROXY); output
// is captured, never streamed, so a failure prints as an UNREAD row
// with the cast stderr on the line below it.
function runCheck(config) {
  const commands = buildCommands(config);
  const blockResult = childProcess.spawnSync(commands[0][0], commands[0].slice(1), {
    encoding: 'utf8',
    env: process.env,
  });
  const block = blockResult.error || blockResult.status !== 0
    ? null
    : (blockResult.stdout || '').trim();
  if (block === null) {
    process.stderr.write(`cast block-number failed: ${(blockResult.stderr || blockResult.error || '').toString().trim()}\n`);
  }
  const results = {};
  const failures = {};
  for (let i = 1; i < commands.length; i += 1) {
    const proxy = config.proxies[i - 1];
    const result = childProcess.spawnSync(commands[i][0], commands[i].slice(1), {
      encoding: 'utf8',
      env: process.env,
    });
    if (result.error || result.status !== 0) {
      results[proxy.name] = null;
      failures[proxy.name] = (result.stderr || result.error || '').toString().trim();
    } else {
      results[proxy.name] = parseVersionOutput(result.stdout);
    }
  }
  const rows = compareRun(config, results);
  process.stdout.write(`${renderTable(config.pin, config.rpcUrl, block, rows)}\n`);
  for (const row of rows) {
    if (row.verdict === 'unread' && failures[row.name]) {
      process.stderr.write(`${row.name}: unread — ${failures[row.name]}\n`);
    }
  }
  return rows.some((row) => row.verdict !== 'match') ? 1 : 0;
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
  if (typeof args.configPath !== 'string' || args.configPath.trim() === '') {
    process.stderr.write('missing required argument: --config <file.json>\n');
    printUsage();
    process.exitCode = 2;
    return;
  }
  let raw;
  try {
    raw = fs.readFileSync(args.configPath, 'utf8');
  } catch (error) {
    process.stderr.write(`cannot read config ${args.configPath}: ${error.message}\n`);
    process.exitCode = 2;
    return;
  }
  let input;
  try {
    input = JSON.parse(raw);
  } catch (error) {
    process.stderr.write(`config ${args.configPath} is not valid JSON: ${error.message}\n`);
    process.exitCode = 2;
    return;
  }
  const validation = validateConfig(input);
  if (!validation.ok) {
    for (const error of validation.errors) process.stderr.write(`error: ${error}\n`);
    process.exitCode = 1;
    return;
  }
  const { config } = validation;
  process.stdout.write(`pin: ${config.pin}\n`);
  process.stdout.write(`rpc (allowlisted): ${config.rpcUrl}\n`);
  for (const line of describeCommands(config)) process.stdout.write(`${line}\n`);
  if (!args.run) {
    process.stdout.write('dry-run: pass --run to execute (read-only cast call version() per proxy)\n');
    return;
  }
  process.exitCode = runCheck(config);
}

if (require.main === module) main();

module.exports = {
  ALLOWED_RPC_URLS,
  CAST_BIN,
  VERSION_SIGNATURE,
  isAddress,
  validateConfig,
  buildCommands,
  describeCommands,
  parseVersionOutput,
  compareVersion,
  compareRun,
  renderTable,
  parseArgs,
};
