#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('deployment-first-gate.cjs'); // r324 emergency-stop freeze
// Deployment-first gate CLI (round 298). Offline: reads a lab
// deployment record JSON (service, liveness probe, baseline),
// prints the per-gate verdict, exit 0 only on go. Never contacts
// anything; a go covers the local lab only.
const fs = require('node:fs');
const {
  evaluateDeploymentFirstGate,
} = require('../src/analysis/deployment-first-gate.js');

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
    console.error('usage: deployment-first-gate.cjs --input <record.json> [--now <iso>] [--json]');
    return 2;
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(input, 'utf8'));
  } catch (err) {
    console.error(`cannot read record: ${err.message}`);
    return 2;
  }
  const result = evaluateDeploymentFirstGate(record, now);
  if (json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`target: ${result.target || '(missing)'}`);
    console.log(`decision: ${result.decision} (dynamicAuditAllowed: ${result.dynamicAuditAllowed})`);
    for (const gate of result.gates) {
      console.log(`  [${gate.ok ? 'PASS' : 'FAIL'}] ${gate.gate}`);
      for (const reason of gate.reasons) console.log(`      - ${reason}`);
    }
    for (const line of result.baselineSummary || []) {
      console.log(`  baseline: ${line}`);
    }
    console.log(result.note);
  }
  return result.ok ? 0 : 1;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
module.exports = { main };
