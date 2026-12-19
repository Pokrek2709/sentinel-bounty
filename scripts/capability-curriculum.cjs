#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('capability-curriculum.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/analysis/capability-curriculum.js (round 359).
// Reads only local files; never touches the network or a target.
// Scores capability per surface class (web2/api/mobile/extension/
// web3/rust/go/npm) from fixture counts only: a claim above
// hypothesis-only without positive+negative fixtures and measured
// recall/FP fails closed, unmeasured classes score null with a
// named gap + curriculum, and disclosed patterns enter as
// hypothesis + falsifier, never payload.
//
//   node scripts/capability-curriculum.cjs --input curriculum.json
//        [--case <name>]
//
// Input is one curriculum object, or { cases: { <name>: { input } } }
// with --case selecting one (the r359 fixture shape).
// Exit: 0 curriculum-complete, 1 built but gaps open,
// 2 usage/IO/validation error.
const fs = require('node:fs');
const { buildCapabilityCurriculum } = require('../src/analysis/capability-curriculum');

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
        'usage: --input <curriculum.json> [--case <name>]\n');
      process.exitCode = 2; return;
    }
    const result = buildCapabilityCurriculum(loadInput(args.input, args.case));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.verdict === 'curriculum-complete' ? 0 : 1;
  } catch (error) {
    process.stderr.write(`capability-curriculum failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
