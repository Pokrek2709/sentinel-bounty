#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('deployed-vs-source.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/verification/deployed-vs-source.js (round 238).
// Reads only local files; never touches the network. --live-plan
// prints the read-only fetches a real round would run OUTSIDE this
// tool (approval-gated upstream) and exits without running them.
//
//   node scripts/deployed-vs-source.cjs --chain solana \
//     --deployed-file programdata.so --claimed-hash <64hex> \
//     [--registry saved-registry.json] [--source-paths paths.txt]
//   node scripts/deployed-vs-source.cjs --chain evm --deployed-hash <64hex> ...
//   node scripts/deployed-vs-source.cjs --chain solana --live-plan <programId>
//
// Exit: 0 match, 1 mismatch/unverified, 2 usage/IO error.
const fs = require('node:fs');
const { verifyDeployedVsSource, liveReadPlan } = require('../src/verification/deployed-vs-source');

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith('--')) { args[a.slice(2)] = argv[i + 1]; i += 1; }
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.chain) {
    process.stderr.write('usage: --chain solana|evm (--deployed-file <f>|--deployed-hash <hex>) '
      + '[--claimed-hash <hex>] [--registry <json>] [--source-paths <txt>] | --live-plan <id>\n');
    process.exitCode = 2; return;
  }
  try {
    if (args['live-plan']) {
      process.stdout.write(`${liveReadPlan(args.chain, args['live-plan']).join('\n')}\n`);
      return;
    }
    const input = { chain: args.chain, claimedHash: args['claimed-hash'] };
    if (args['deployed-file']) input.deployedBytecode = fs.readFileSync(args['deployed-file']);
    if (args['deployed-hash']) input.deployedHash = args['deployed-hash'];
    if (args.registry) input.registry = JSON.parse(fs.readFileSync(args.registry, 'utf8'));
    if (args['source-paths']) {
      input.sourcePaths = fs.readFileSync(args['source-paths'], 'utf8')
        .split('\n').map((s) => s.trim()).filter(Boolean);
    }
    const result = verifyDeployedVsSource(input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.verdict === 'match' ? 0 : 1;
  } catch (error) {
    process.stderr.write(`deployed-vs-source failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
