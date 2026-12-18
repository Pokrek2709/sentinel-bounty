#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('governance-enumeration.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/verification/governance-enumeration.js (round 254).
// Reads only local files; never touches the network. --live-plan
// prints the read-only reads a real round would run OUTSIDE this
// tool (approval-gated upstream) and exits without running them.
//
//   node scripts/governance-enumeration.cjs --input enumeration.json
//   node scripts/governance-enumeration.cjs --input cases.json --case maxy
//   node scripts/governance-enumeration.cjs --live-plan evm 0x...
//   node scripts/governance-enumeration.cjs --live-plan solana <programId>
//
// Exit: 0 clean/informational, 1 flagged/unverified, 2 usage/IO error.
const fs = require('node:fs');
const { evaluateGovernance, liveReadPlan } = require('../src/verification/governance-enumeration');

function parseArgs(argv) {
  const args = { positional: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith('--')) { args[a.slice(2)] = argv[i + 1]; i += 1; } else args.positional.push(a);
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  try {
    if (args['live-plan']) {
      const address = args.positional[0];
      if (!address) throw new Error('--live-plan needs an address argument');
      process.stdout.write(`${liveReadPlan(args['live-plan'], address).join('\n')}\n`);
      return;
    }
    if (!args.input) {
      process.stderr.write('usage: --input <enumeration.json> [--case <name>] | --live-plan evm|solana <address>\n');
      process.exitCode = 2; return;
    }
    let input = JSON.parse(fs.readFileSync(args.input, 'utf8'));
    if (args.case) {
      if (!input.cases || !input.cases[args.case]) throw new Error(`no case named ${args.case} in ${args.input}`);
      input = input.cases[args.case];
    }
    const result = evaluateGovernance(input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = (result.verdict === 'flagged' || result.verdict === 'unverified') ? 1 : 0;
  } catch (error) {
    process.stderr.write(`governance-enumeration failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
