#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('risk-decision.cjs'); // r324 emergency-stop freeze
// Risk-decision document generator CLI (round 290). Offline:
// reads a risk-decision record JSON (written rules verbatim or
// recorded, grey dimensions, consequences, opening conditions,
// embedded r288 preflight record), renders the decision document
// the user decides from. Exit 0 when a decisive recommendation
// (buka / tetap-watchlist / skip) is generated, 1 when the data
// is insufficient and the recommendation is unknown (fail-closed),
// 2 on usage/IO errors. Never contacts a target; the document
// authorizes nothing by itself.
const fs = require('node:fs');
const {
  generateRiskDecision,
} = require('../src/analysis/risk-decision.js');

function main(argv) {
  let input = null;
  let caseName = null;
  let now = new Date().toISOString();
  let json = false;
  let out = null;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--input') input = argv[++i];
    else if (argv[i] === '--case') caseName = argv[++i];
    else if (argv[i] === '--now') now = argv[++i];
    else if (argv[i] === '--json') json = true;
    else if (argv[i] === '--out') out = argv[++i];
    else {
      console.error(`unknown argument: ${argv[i]}`);
      return 2;
    }
  }
  if (!input) {
    console.error('usage: risk-decision.cjs --input <record.json> ' +
      '[--case <name>] [--now <iso>] [--json] [--out <doc.md>]');
    return 2;
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(input, 'utf8'));
  } catch (err) {
    console.error(`cannot read record: ${err.message}`);
    return 2;
  }
  let record = parsed;
  if (caseName !== null) {
    record = parsed && parsed.cases ? parsed.cases[caseName] : undefined;
    if (!record) {
      console.error(`case not found: ${caseName}`);
      return 2;
    }
  }
  const result = generateRiskDecision(record, now);
  if (out) {
    try {
      fs.writeFileSync(out, result.markdown);
    } catch (err) {
      console.error(`cannot write document: ${err.message}`);
      return 2;
    }
  }
  if (json) {
    console.log(JSON.stringify(result, null, 2));
  } else if (!out) {
    console.log(result.markdown);
  } else {
    console.log(`program: ${result.program || '(missing)'}`);
    console.log(`recommendation: ${result.recommendation}`);
    console.log(`preflight r288: ${result.preflight.decision}`);
    console.log(`document written: ${out}`);
  }
  return result.ok ? 0 : 1;
}

process.exit(main(process.argv.slice(2)));
