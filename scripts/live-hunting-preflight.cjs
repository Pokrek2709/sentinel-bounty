#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('live-hunting-preflight.cjs'); // r324 emergency-stop freeze
// Live-hunting pre-flight gate CLI (round 288). Offline: reads a
// preflight record JSON (program rules verified verbatim, enroll
// state, stop conditions, planned sibling ledger), prints the
// per-gate verdict, exit 0 only on go. Never contacts a target;
// a go authorizes nothing beyond the user's word already recorded
// in the record.
const fs = require('node:fs');
const {
  evaluateLiveHuntingPreflight,
} = require('../src/analysis/live-hunting-preflight.js');

function main(argv) {
  let input = null;
  let now = new Date().toISOString();
  let json = false;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--input') input = argv[++i];
    else if (argv[i] === '--now') now = argv[++i];
    else if (argv[i] === '--json') json = true;
    else {
      console.error(`unknown argument: ${argv[i]}`);
      return 2;
    }
  }
  if (!input) {
    console.error('usage: live-hunting-preflight.cjs --input <record.json> [--now <iso>] [--json]');
    return 2;
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(input, 'utf8'));
  } catch (err) {
    console.error(`cannot read record: ${err.message}`);
    return 2;
  }
  const result = evaluateLiveHuntingPreflight(record, now);
  if (json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`program: ${result.program || '(missing)'}`);
    console.log(`decision: ${result.decision} (huntingAllowed: ${result.huntingAllowed})`);
    for (const gate of result.gates) {
      console.log(`  [${gate.ok ? 'PASS' : 'FAIL'}] ${gate.gate}`);
      for (const reason of gate.reasons) console.log(`      - ${reason}`);
    }
    console.log(result.note);
  }
  return result.ok ? 0 : 1;
}

process.exit(main(process.argv.slice(2)));
