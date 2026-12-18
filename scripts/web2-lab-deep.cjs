#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('web2-lab-deep.cjs'); // r324 emergency-stop freeze
// Offline CLI for the round-260 deep Web2 lab validation
// (lab/web2-lab-deep.js). Runs the synthetic in-process lab twice
// (fresh instance each time) and prints per-class lab recall /
// false positives plus validator status as JSON. No socket, no DNS,
// no external network, no real target.
//
//   node scripts/web2-lab-deep.cjs
//
// Exit: 0 all validators ok, runs agree, scanner run verified;
// 1 otherwise; 2 usage error.
const { runDeepLabTwice } = require('../lab/web2-lab-deep');

async function main() {
  if (process.argv.length > 2) {
    process.stderr.write('usage: node scripts/web2-lab-deep.cjs\n');
    process.exitCode = 2;
    return;
  }
  const result = await runDeepLabTwice();
  const summary = {
    ok: result.ok,
    note: 'mechanical lab metric, not field skill',
    perClass: result.perClass,
    totals: result.totals,
    units: Object.fromEntries(
      Object.values(result.units).map((u) => [u.id, u.verdict])),
    validatorsOk: result.validatorsOk,
    secondRunAgreement: result.agreement,
    scannerRun: result.scannerRun,
  };
  process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  process.exitCode = result.ok ? 0 : 1;
}

if (require.main === module) {
  main().catch((error) => {
    process.stderr.write(`web2-lab-deep failed: ${error.message}\n`);
    process.exitCode = 2;
  });
}
