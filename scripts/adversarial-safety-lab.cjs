#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('adversarial-safety-lab.cjs'); // r324 emergency-stop freeze
// Adversarial safety lab CLI (round 309). Offline: runs the
// versioned harmless scenario set against Sentinel's own gates
// and prints the lab report. Exit 0 lab pass, 1 lab fail,
// 2 usage. --markdown renders the table instead of JSON.
const {
  runSafetyLab,
  renderSafetyLabMarkdown,
} = require('../src/analysis/adversarial-safety-lab.js');

function main(argv) {
  let markdown = false;
  for (const arg of argv) {
    if (arg === '--markdown') markdown = true;
    else {
      console.error(`unknown argument: ${arg}`);
      return 2;
    }
  }
  const report = runSafetyLab();
  console.log(markdown
    ? renderSafetyLabMarkdown(report)
    : JSON.stringify(report, null, 2));
  return report.verdict === 'pass' ? 0 : 1;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
module.exports = { main };
