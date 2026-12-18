#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('claim-vs-live.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/verification/claim-vs-live.js (round 255).
// Reads only local files; never touches the network. --template
// prints the pinned-claim template to fill in before judging.
//
//   node scripts/claim-vs-live.cjs --template
//   node scripts/claim-vs-live.cjs --input claims.json [--case maxy]
//
// Exit: 0 gate ok (record fully pinned, any derived verdict),
// 1 gate not ok (unverified / inconsistent pins), 2 usage/IO error.
const fs = require('node:fs');
const { validateClaimGate, CLAIM_TEMPLATE } = require('../src/verification/claim-vs-live');

function parseArgs(argv) {
  const args = { positional: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--template') args.template = true;
    else if (a.startsWith('--')) { args[a.slice(2)] = argv[i + 1]; i += 1; }
    else args.positional.push(a);
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  try {
    if (args.template) {
      process.stdout.write(CLAIM_TEMPLATE);
      return;
    }
    if (!args.input) {
      process.stderr.write('usage: --input <claims.json> [--case <name>] | --template\n');
      process.exitCode = 2; return;
    }
    let input = JSON.parse(fs.readFileSync(args.input, 'utf8'));
    if (args.case) {
      if (!input.cases || !input.cases[args.case]) throw new Error(`no case named ${args.case} in ${args.input}`);
      input = input.cases[args.case];
    }
    const result = validateClaimGate(input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`claim-vs-live failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
