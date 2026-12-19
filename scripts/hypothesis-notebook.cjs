#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('hypothesis-notebook.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/analysis/hypothesis-notebook.js (round 354).
// Reads only local files; never touches the network, never scans,
// never probes a target. The notebook is the operator's persistent
// record of unproven candidates + target memory; entries come back
// as hypotheses, never findings. With --previous, the merge is
// validated append-only before anything is reported.
//
//   node scripts/hypothesis-notebook.cjs --input notebook.json
//        [--case <name>] [--previous prev.json]
//
// Input is one notebook object, or { cases: { <name>: { input } } }
// with --case selecting one (the r354 fixture shape). --previous
// takes the same shapes.
// Exit: 0 built with at least one unproven entry or reaudit
// trigger, 1 built but everything settled and nothing triggered,
// 2 usage/IO/validation error.
const fs = require('node:fs');
const {
  buildHypothesisNotebook, mergeHypothesisNotebook,
} = require('../src/analysis/hypothesis-notebook');

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith('--')) { args[a.slice(2)] = argv[i + 1]; i += 1; }
    else { args.positional = a; }
  }
  return args;
}

function loadNotebook(file, caseName) {
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (parsed && typeof parsed === 'object' && parsed.cases) {
    if (!caseName || !parsed.cases[caseName]) {
      throw new Error(
        `--case must name one of: ${Object.keys(parsed.cases).join(', ')}`);
    }
    return parsed.cases[caseName].input;
  }
  return parsed;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  try {
    if (!args.input) {
      process.stderr.write(
        'usage: --input <notebook.json> [--case <name>] [--previous <prev.json>]\n');
      process.exitCode = 2; return;
    }
    const input = loadNotebook(args.input, args.case);
    const result = args.previous
      ? mergeHypothesisNotebook(loadNotebook(args.previous, args.case), input)
      : buildHypothesisNotebook(input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = (result.summary.unproven > 0
      || result.summary.reauditTriggers > 0) ? 0 : 1;
  } catch (error) {
    process.stderr.write(`hypothesis-notebook failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
