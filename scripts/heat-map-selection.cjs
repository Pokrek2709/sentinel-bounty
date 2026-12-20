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
//        [--router-input <router.json>] [--program-facts <facts.json>]
//   (r361: shared program facts from the r351 router, so capital/
//   fee/AI facts verified there are not re-asked here)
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
const {
  buildProgramFacts,
} = require('../src/analysis/target-condition-router');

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
    const input = loadInput(args.input, args.case);
    if (args['router-input'] && args['program-facts']) {
      throw new Error(
        '--router-input and --program-facts are mutually exclusive');
    }
    if (args['router-input']) {
      const routerInput = JSON.parse(
        fs.readFileSync(args['router-input'], 'utf8'));
      input.programFacts = buildProgramFacts(routerInput,
        { smell: input.smell });
      delete input.smell;
    } else if (args['program-facts']) {
      const facts = JSON.parse(
        fs.readFileSync(args['program-facts'], 'utf8'));
      // Accept a bare facts record or a router output carrying one.
      input.programFacts = facts.programFacts || facts;
    }
    const result = buildHeatMapSelection(input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.selected ? 0 : 1;
  } catch (error) {
    process.stderr.write(`heat-map-selection failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
