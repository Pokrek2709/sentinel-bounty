#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('evidence-pack.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/analysis/evidence-pack.js (round 358).
// Reads only local files; never touches the network or a target.
// Validates a Web2/mobile/extension evidence pack: redacted
// request/response pairs (pin hash recomputed), screenshot/video
// metadata+hash, dummy account/workspace map, reproduction
// steps, falsifier with control, timestamps, and the evidence
// hash chain. Unpinned evidence, missing/unproven redaction,
// secret/PII-shaped material, and "confirmed" without the
// r237+r299+r300 gate all fail closed; secret/PII values are
// never printed, including in errors.
//
//   node scripts/evidence-pack.cjs --input pack.json
//        [--case <name>]
//
// Input is one pack object, or { cases: { <name>: { input } } }
// with --case selecting one (the r358 fixture shape).
// Exit: 0 pack ready (pack-ready-for-gate / confirmed-pack-ready),
// 1 built but needs-evidence or falsified, 2 usage/IO/validation
// error.
const fs = require('node:fs');
const { buildEvidencePack } = require('../src/analysis/evidence-pack');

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
        'usage: --input <pack.json> [--case <name>]\n');
      process.exitCode = 2; return;
    }
    const result = buildEvidencePack(loadInput(args.input, args.case));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = ['pack-ready-for-gate', 'confirmed-pack-ready']
      .includes(result.verdict) ? 0 : 1;
  } catch (error) {
    process.stderr.write(`evidence-pack failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
