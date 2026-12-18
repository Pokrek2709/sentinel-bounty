#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('pattern-quarantine.cjs'); // r324 emergency-stop freeze
// Pattern-quarantine CLI (round 311). Offline: reads a JSON
// record { store?, operations: [{op, ...}] } where op is
// submit|approve|reject|rollback, applies them in order, and
// prints { store, active, status }. Exit 0 when every
// operation applied, 1 on a refused operation, 2 usage/IO.
const fs = require('node:fs');
const {
  submitPattern,
  approvePattern,
  rejectPattern,
  rollbackPattern,
  activePatterns,
  quarantineStatus,
} = require('../src/analysis/pattern-quarantine.js');

const OPS = {
  submit: submitPattern,
  approve: approvePattern,
  reject: rejectPattern,
  rollback: rollbackPattern,
};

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
    console.error('usage: pattern-quarantine.cjs --input <record.json>');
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
    let store = record.store || null;
    const results = [];
    for (const operation of record.operations || []) {
      const fn = OPS[operation.op];
      if (!fn) throw new Error(`unknown operation "${operation.op}"`);
      const out = fn(store, operation);
      store = out.store;
      const { store: _ignored, ...rest } = out;
      results.push({ op: operation.op, ...rest });
    }
    console.log(JSON.stringify({
      results,
      active: activePatterns(store),
      status: quarantineStatus(store),
      store,
    }, null, 2));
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
