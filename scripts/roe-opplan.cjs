#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('roe-opplan.cjs'); // r324 emergency-stop freeze
// RoE/OPPLAN CLI (round 312). Offline: reads a JSON record
// { roe, objectives, now?, actions?: [{objectiveId, requests,
// noise, at}] }, builds the plan, runs the actions through the
// budget/noise governor, prints plan + decisions. Exit 0 when
// the plan is valid, 1 when invalid, 2 usage/IO. Sends nothing.
const fs = require('node:fs');
const {
  buildOpplan,
  createNoiseGovernor,
} = require('../src/analysis/roe-opplan.js');

function main(argv) {
  let input = null;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--input') input = argv[++i];
    else {
      console.error(`unknown argument: ${argv[i]}`);
      return 2;
    }
  }
  if (!input) {
    console.error('usage: roe-opplan.cjs --input <record.json>');
    return 2;
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(input, 'utf8'));
  } catch (err) {
    console.error(`cannot read record: ${err.message}`);
    return 2;
  }
  try {
    const plan = buildOpplan(record.roe, record.objectives, record.now);
    const governor = createNoiseGovernor(plan);
    const decisions = (record.actions || []).map((action) => ({
      objectiveId: action.objectiveId,
      ...governor.recordAction(action.objectiveId, action),
    }));
    console.log(JSON.stringify(
      { plan, decisions, status: governor.status() }, null, 2));
    return 0;
  } catch (err) {
    console.error(err.message);
    return 1;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
module.exports = { main };
