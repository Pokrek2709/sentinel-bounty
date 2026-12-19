#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('target-condition-router.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/analysis/target-condition-router.js (round 351).
// Reads only local files; never touches the network, never scans.
// The operator supplies target conditions read verbatim from the
// official program page; omit a condition when unknown (fail-closed).
//
//   node scripts/target-condition-router.cjs --input target.json [--case <name>]
//
// Input is one target object, or { cases: { <name>: { input } } }
// with --case selecting one (the r351 fixture shape).
// Exit: 0 routed (source-audit/manual/recon-only), 1 no-go,
// 2 usage/IO error.
const fs = require('node:fs');
const { routeTarget } = require('../src/analysis/target-condition-router');

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith('--')) { args[a.slice(2)] = argv[i + 1]; i += 1; }
    else { args.positional = a; }
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  try {
    if (!args.input) {
      process.stderr.write('usage: --input <target.json> [--case <name>]\n');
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
    const result = routeTarget(input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.mode === 'no-go' ? 1 : 0;
  } catch (error) {
    process.stderr.write(`target-condition-router failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
