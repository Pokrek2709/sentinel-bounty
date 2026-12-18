#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('recon-scope.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/verification/recon-scope.js (round 259).
// Reads only local files; never touches the network. --template
// prints the vague-scope recon checklist to fill in before
// judging a record.
//
//   node scripts/recon-scope.cjs --template
//   node scripts/recon-scope.cjs --input recon.json [--case prom]
//
// Exit: 0 record ok (completely pinned, asserted verdict equals
// derived), 1 record not ok (incomplete / inconsistent, derived
// parkir fail-closed), 2 usage/IO error.
const fs = require('node:fs');
const { validateReconScope, RECON_TEMPLATE } = require('../src/verification/recon-scope');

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
      process.stdout.write(RECON_TEMPLATE);
      return;
    }
    if (!args.input) {
      process.stderr.write('usage: --input <recon.json> [--case <name>] | --template\n');
      process.exitCode = 2; return;
    }
    let input = JSON.parse(fs.readFileSync(args.input, 'utf8'));
    if (args.case) {
      if (!input.cases || !input.cases[args.case]) throw new Error(`no case named ${args.case} in ${args.input}`);
      input = input.cases[args.case];
    }
    const result = validateReconScope(input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`recon-scope failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
