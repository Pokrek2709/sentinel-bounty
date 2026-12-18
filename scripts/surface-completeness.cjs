#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('surface-completeness.cjs'); // r324 emergency-stop freeze
// Surface completeness CLI (round 286). Local only: reads a
// structured JSON checklist already on disk; never fetches or
// touches the network. Exit 0 when the gate is complete for the
// phase, 1 when blocked (pending/missing surface), 2 usage/IO.
//
//   node scripts/surface-completeness.cjs --template
//   node scripts/surface-completeness.cjs --input surfaces.json
//     [--case maxy] [--phase verdict|recon] [--format json|markdown]
const fs = require('node:fs');
const {
  evaluateSurfaceCompleteness,
  renderSurfaceMarkdown,
  SURFACE_TEMPLATE,
} = require('../src/analysis/surface-completeness');

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--template') args.template = true;
    else if (arg.startsWith('--')) { args[arg.slice(2)] = argv[i + 1]; i += 1; }
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.template) {
    process.stdout.write(SURFACE_TEMPLATE);
    return;
  }
  if (!args.input) {
    process.stderr.write(
      'usage: surface-completeness.cjs --input <surfaces.json> [--case <name>]'
      + ' [--phase verdict|recon] [--format json|markdown] | --template\n',
    );
    process.exit(2);
  }
  let input = JSON.parse(fs.readFileSync(args.input, 'utf8'));
  if (args.case) {
    if (!input.cases || !input.cases[args.case]) {
      throw new Error(`no case named ${args.case} in ${args.input}`);
    }
    input = input.cases[args.case];
  }
  const result = evaluateSurfaceCompleteness(
    input, args.phase ? { phase: args.phase } : {},
  );
  if (args.format === 'markdown') process.stdout.write(renderSurfaceMarkdown(result));
  else process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exit(result.complete && result.errors.length === 0 ? 0 : 1);
}

try {
  main();
} catch (err) {
  process.stderr.write(`${err.message}\n`);
  process.exit(2);
}
