#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('audit-duplicate-check.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/analysis/audit-duplicate-check.js (round
// 256). Reads only local files; never touches the network.
// --template prints the ledger/search template to fill in before
// drafting; the search itself is run by the operator against the
// public audit sources and recorded, never run by this tool.
//
//   node scripts/audit-duplicate-check.cjs --template
//   node scripts/audit-duplicate-check.cjs --input ledger.json [--case exponentR234]
//
// Exit: 0 gate ok (covered-distinct / no-coverage-found),
// 1 gate not ok (duplicate / unverified), 2 usage/IO error.
const fs = require('node:fs');
const {
  validateAuditDuplicateCheck,
  AUDIT_DUPLICATE_TEMPLATE,
} = require('../src/analysis/audit-duplicate-check');

function parseArgs(argv) {
  const args = { positional: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--template') args.template = true;
    else if (a.startsWith('--')) { args[a.slice(2)] = argv[i + 1]; i += 1; }
    else args.positional.push(a);
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  try {
    if (args.template) {
      process.stdout.write(AUDIT_DUPLICATE_TEMPLATE);
      return;
    }
    if (!args.input) {
      process.stderr.write('usage: --input <ledger.json> [--case <name>] | --template\n');
      process.exitCode = 2; return;
    }
    let input = JSON.parse(fs.readFileSync(args.input, 'utf8'));
    if (args.case) {
      if (!input.cases || !input.cases[args.case]) throw new Error(`no case named ${args.case} in ${args.input}`);
      input = input.cases[args.case];
    }
    const result = validateAuditDuplicateCheck(input);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`audit-duplicate-check failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

main();
