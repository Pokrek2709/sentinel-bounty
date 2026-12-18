#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('independent-falsifier.cjs'); // r324 emergency-stop freeze
// Independent falsifier CLI (round 300). Offline: reads a
// falsifier record JSON (blind replay + negative control),
// prints the verdict, exit 0 only when the claim survived.
// Never contacts a target; running a replay is the operator's
// lab work, this judges the record.
const fs = require('node:fs');
const { evaluateFalsifier } = require('../src/analysis/independent-falsifier.js');

function main(argv) {
  let input = null;
  let json = false;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--input') input = argv[++i];
    else if (argv[i] === '--json') json = true;
    else {
      console.error(`unknown argument: ${argv[i]}`);
      return 2;
    }
  }
  if (!input) {
    console.error('usage: independent-falsifier.cjs --input <record.json> [--json]');
    return 2;
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(input, 'utf8'));
  } catch (err) {
    console.error(`cannot read record: ${err.message}`);
    return 2;
  }
  const result = evaluateFalsifier(record);
  if (json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`claim: ${result.claimId || '(missing)'}`);
    console.log(`falsifier verdict: ${result.verdict}`);
    for (const e of result.errors) console.log(`  - ${e}`);
  }
  return result.ok ? 0 : 1;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
module.exports = { main };
