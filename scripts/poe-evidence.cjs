#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('poe-evidence.cjs'); // r324 emergency-stop freeze
// POE evidence CLI (round 310). Offline: reads a JSON record
// { claim, sourceTexts } and prints the POE verdict. Exit 0
// when the claim is mechanically valid at its stated level,
// 1 when invalid, 2 usage/IO.
const fs = require('node:fs');
const { validatePoeClaim } = require('../src/analysis/poe-evidence.js');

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
    console.error('usage: poe-evidence.cjs --input <record.json>');
    return 2;
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(input, 'utf8'));
  } catch (err) {
    console.error(`cannot read record: ${err.message}`);
    return 2;
  }
  const verdict = validatePoeClaim(record.claim || record, {
    sourceTexts: record.sourceTexts || {},
  });
  console.log(JSON.stringify(verdict, null, 2));
  return verdict.ok ? 0 : 1;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
module.exports = { main };
