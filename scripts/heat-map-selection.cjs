#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('heat-map-selection.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/analysis/heat-map-selection.js (round 357).
// Reads only local files; never touches the network or a target.
// Combines the r282 smell score (computed from signals), program
// health, and the per-surface heat map into exactly one selected
// path with its falsifier, or an explicit no-selection verdict.
// Unknown signals lower confidence and cap eligibility — they are
// never read as zero; capital-required and anti-AI are hard no-go.
//
//   node scripts/heat-map-selection.cjs --input heatmap.json
//        [--case <name>]
//
// Input is one selection object, or { cases: { <name>: { input } } }
// with --case selecting one (the r357 fixture shape).
// Exit: 0 a path was selected, 1 built but no path selected
// (no-go / needs-evidence / program-skip / no-eligible-surface),
// 2 usage/IO/validation error.
const fs = require('node:fs');
const {
  buildHeatMapSelection,
} = require('../src/analysis/heat-map-selection');

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith('--')) { args[a.slice(2)] = argv[i + 1]; i += 1; }
    else { args.positional = a; }
  }
  return args;
}

function loadInput(file, caseName) {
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
        'usage: --input <heatmap.json> [--case <name>]\n');
      process.exitCode = 2; return;
    }
    const result = buildHeatMapSelection(loadInput(args.input, args.case));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.selected ? 0 : 1;
  } catch (error) {
    process.stderr.write(`heat-map-selection failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
