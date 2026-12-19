#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('feature-flow-graph.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/analysis/feature-flow-graph.js (round 353).
// Reads only local files; never touches the network, never scans,
// never probes a sibling surface. Flow signatures come from the
// operator's source/docs reading or own-account observation;
// sibling differences come back as hypotheses, never findings.
//
//   node scripts/feature-flow-graph.cjs --input flow.json [--case <name>]
//
// Input is one feature-flow object, or { cases: { <name>: { input } } }
// with --case selecting one (the r353 fixture shape).
// Exit: 0 graph built with at least one tested in-scope sibling
// cell, 1 built but nothing tested, 2 usage/IO/validation error.
const fs = require('node:fs');
const { buildFeatureFlowGraph } = require('../src/analysis/feature-flow-graph');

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
      process.stderr.write('usage: --input <flow.json> [--case <name>]\n');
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
    const result = buildFeatureFlowGraph(input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.denominator.testedCells > 0 ? 0 : 1;
  } catch (error) {
    process.stderr.write(`feature-flow-graph failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
