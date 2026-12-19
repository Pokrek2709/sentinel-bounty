#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('bundle-artifact-miner.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/analysis/bundle-artifact-miner.js (round 356).
// Reads only local files; never touches the network, never crawls,
// never probes a target. Artifacts must arrive pinned (ref + sha256
// matching the supplied content) or the run fails closed. Mined
// surface comes back as hypotheses, never findings, and secret-like
// values are redacted (hash only) in the output.
//
//   node scripts/bundle-artifact-miner.cjs --input mining.json
//        [--case <name>]
//
// Input is one mining object, or { cases: { <name>: { input } } }
// with --case selecting one (the r356 fixture shape).
// Exit: 0 built with at least one hypothesis, 1 built but no
// hypothesis (clean inventory / context only), 2 usage/IO/
// validation error.
const fs = require('node:fs');
const {
  buildBundleArtifactMining,
} = require('../src/analysis/bundle-artifact-miner');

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
        'usage: --input <mining.json> [--case <name>]\n');
      process.exitCode = 2; return;
    }
    const result = buildBundleArtifactMining(loadInput(args.input, args.case));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.summary.hypotheses > 0 ? 0 : 1;
  } catch (error) {
    process.stderr.write(`bundle-artifact-miner failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
