#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('evidence-receipt.cjs'); // r324 emergency-stop freeze
// Evidence receipt CLI (round 299). Offline, local files only.
//   validate: --input <receipt.json> [--base-dir <dir>] [--json]
//             exit 0 only when every evidence file exists and its
//             recomputed SHA-256 matches the receipt.
//   create:   --create --claim-id <id> --obs <obsId>=<path>...
//             [--base-dir <dir>]  prints the receipt JSON built
//             by reading the files and hashing them host-side.
const fs = require('node:fs');
const {
  buildEvidenceReceipt,
  validateEvidenceReceipt,
} = require('../src/analysis/evidence-receipt.js');

function main(argv) {
  let input = null;
  let baseDir = null;
  let json = false;
  let create = false;
  let claimId = null;
  const obs = [];
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--input') input = argv[++i];
    else if (argv[i] === '--base-dir') baseDir = argv[++i];
    else if (argv[i] === '--json') json = true;
    else if (argv[i] === '--create') create = true;
    else if (argv[i] === '--claim-id') claimId = argv[++i];
    else if (argv[i] === '--obs') obs.push(argv[++i]);
    else {
      console.error(`unknown argument: ${argv[i]}`);
      return 2;
    }
  }
  if (create) {
    const entries = obs.map((spec) => {
      const eq = String(spec || '').indexOf('=');
      return eq > 0
        ? { observationId: spec.slice(0, eq), path: spec.slice(eq + 1) }
        : { observationId: null, path: spec };
    });
    try {
      const receipt = buildEvidenceReceipt(claimId, entries, { baseDir });
      console.log(JSON.stringify(receipt, null, 2));
      return 0;
    } catch (err) {
      console.error(err.message);
      return 1;
    }
  }
  if (!input) {
    console.error('usage: evidence-receipt.cjs --input <receipt.json> [--base-dir <dir>] [--json]');
    console.error('   or: evidence-receipt.cjs --create --claim-id <id> --obs <obsId>=<path>...');
    return 2;
  }
  let receipt;
  try {
    receipt = JSON.parse(fs.readFileSync(input, 'utf8'));
  } catch (err) {
    console.error(`cannot read receipt: ${err.message}`);
    return 2;
  }
  const result = validateEvidenceReceipt(receipt, { baseDir });
  if (json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`claim: ${result.claimId || '(missing)'}`);
    console.log(`receipt: ${result.ok ? 'VALID' : 'INVALID'}`);
    for (const c of result.checked) {
      console.log(`  [${c.exists && c.hashMatches ? 'PASS' : 'FAIL'}] ${c.observationId} ${c.path}`);
    }
    for (const e of result.errors) console.log(`  - ${e}`);
  }
  return result.ok ? 0 : 1;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
module.exports = { main };
