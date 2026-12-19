#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('asset-graph.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/analysis/asset-graph.js (round 352).
// Reads only local files; never touches the network, never scans,
// never enumerates. Nodes/edges come from passive/official
// sources supplied by the operator; active-source labels are
// rejected by the module.
//
//   node scripts/asset-graph.cjs --input graph.json [--case <name>]
//
// Input is one graph object, or { cases: { <name>: { input } } }
// with --case selecting one (the r352 fixture shape).
// Exit: 0 graph built with at least one reachable asset,
// 1 built but nothing reachable, 2 usage/IO/validation error.
const fs = require('node:fs');
const { buildAssetGraph } = require('../src/analysis/asset-graph');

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
      process.stderr.write('usage: --input <graph.json> [--case <name>]\n');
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
    const result = buildAssetGraph(input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.denominator.reachable > 0 ? 0 : 1;
  } catch (error) {
    process.stderr.write(`asset-graph failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
