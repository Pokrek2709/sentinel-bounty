#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('target-smell.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/analysis/target-smell.js (round 282).
// Reads only local files; never touches the network. The operator
// supplies structured signals read from public program pages /
// prior round docs; omit a signal when unknown (fail-closed).
//
//   node scripts/target-smell.cjs --template
//   node scripts/target-smell.cjs --input target.json [--case <name>]
//
// Input is one target object, or { cases: { <name>: { input } } }
// with --case selecting one (the r282 retrospective fixture shape).
// Exit: 0 prioritas/watchlist, 1 skip, 2 usage/IO error.
const fs = require('node:fs');
const { scoreTarget, TARGET_SMELL_TEMPLATE } = require('../src/analysis/target-smell');

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--template') args.template = true;
    else if (a.startsWith('--')) { args[a.slice(2)] = argv[i + 1]; i += 1; }
    else { args.positional = a; }
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  try {
    if (args.template) {
      process.stdout.write(TARGET_SMELL_TEMPLATE);
      return;
    }
    if (!args.input) {
      process.stderr.write('usage: --input <target.json> [--case <name>] | --template\n');
      process.exitCode = 2; return;
    }
    const parsed = JSON.parse(fs.readFileSync(args.input, 'utf8'));
    let input = parsed;
    if (parsed && typeof parsed === 'object' && parsed.cases) {
      if (!args.case || !parsed.cases[args.case]) {
        process.stderr.write(`--case must name one of: ${Object.keys(parsed.cases).join(', ')}\n`);
        process.exitCode = 2; return;
      }
      input = parsed.cases[args.case].input;
    }
    const result = scoreTarget(input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.verdict === 'skip' ? 1 : 0;
  } catch (error) {
    process.stderr.write(`target-smell failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
