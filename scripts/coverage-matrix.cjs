#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('coverage-matrix.cjs'); // r324 emergency-stop freeze
// Coverage-matrix CLI (round 308). Offline: reads a JSON record
// { target, anchor, assets, domains, cells }, builds the
// anchored coverage matrix, derives r301 work orders for the
// gaps plus r326 unreachable-mitigation work orders, prints
// JSON (or markdown with --markdown). --claim "<text>" runs the
// r326 reporting validator over a verdict sentence. Exit 0 when
// the matrix is complete (and the claim, if given, valid), 1
// when incomplete/invalid, 2 usage/IO.
const fs = require('node:fs');
const {
  buildCoverageMatrix,
  deriveCoverageWorkOrders,
  deriveUnreachableMitigationWorkOrders,
  validateCoverageClaim,
  renderCoverageMarkdown,
} = require('../src/analysis/coverage-matrix.js');

function main(argv) {
  let input = null;
  let markdown = false;
  let claim = null;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--input') input = argv[++i];
    else if (argv[i] === '--markdown') markdown = true;
    else if (argv[i] === '--claim') claim = argv[++i];
    else {
      console.error(`unknown argument: ${argv[i]}`);
      return 2;
    }
  }
  if (!input) {
    console.error('usage: coverage-matrix.cjs --input <record.json> [--markdown] [--claim <text>]');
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
    const matrix = buildCoverageMatrix(record);
    const claimValidation = claim === null
      ? null : validateCoverageClaim(matrix, claim);
    if (markdown) {
      console.log(renderCoverageMarkdown(matrix));
      if (claimValidation && !claimValidation.ok) {
        console.error(claimValidation.errors.join('\n'));
      }
    } else {
      console.log(JSON.stringify({
        ...matrix,
        workOrders: deriveCoverageWorkOrders(matrix),
        mitigationWorkOrders: deriveUnreachableMitigationWorkOrders(matrix),
        ...(claimValidation ? { claimValidation } : {}),
      }, null, 2));
    }
    if (claimValidation && !claimValidation.ok) return 1;
    return matrix.complete ? 0 : 1;
  } catch (err) {
    console.error(err.message);
    return 1;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
module.exports = { main };
