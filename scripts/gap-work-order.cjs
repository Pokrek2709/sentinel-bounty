#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('gap-work-order.cjs'); // r324 emergency-stop freeze
// Gap work-order CLI (round 301). Offline: reads a JSON record
// { surface: <r286 checklist input>, trace?: <round trace
// record> }, derives structured work orders from the coverage
// gaps, validates them, and prints work orders (+ trace) as
// JSON. Exit 0 when work orders (and trace, if given) are
// valid, 1 when invalid, 2 usage/IO.
const fs = require('node:fs');
const {
  deriveWorkOrders,
  validateWorkOrders,
  buildRoundTrace,
} = require('../src/analysis/gap-work-order.js');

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
    console.error('usage: gap-work-order.cjs --input <record.json>');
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
    const derived = deriveWorkOrders(record.surface || record);
    const validation = validateWorkOrders(derived.workOrders);
    const out = { ...derived, validation };
    if (record.trace) {
      out.trace = buildRoundTrace({
        ...record.trace,
        workOrders: record.trace.workOrders || derived.workOrders,
      });
    }
    console.log(JSON.stringify(out, null, 2));
    return validation.ok ? 0 : 1;
  } catch (err) {
    console.error(err.message);
    return 1;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
module.exports = { main };
