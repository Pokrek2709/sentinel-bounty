#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('chain-dig.cjs'); // r324 emergency-stop freeze
// Offline CLI for src/analysis/chain-dig.js (round 283).
// Reads only local files; never touches the network. The
// operator encodes sweep results / a dug chain from source
// they already hold; omit a field when not checked
// (fail-closed), empty array = checked-none, null = unverified.
//
//   node scripts/chain-dig.cjs --template
//   node scripts/chain-dig.cjs --input sweep.json [--limit 1-3]
//     [--min-score n] [--dig-template]
//   node scripts/chain-dig.cjs --chain chain.json
//     [--draft draft.md --audit-duplicate ledger.json]
//
// --input takes a JSON array of function records, or an object
// with a "sweep" array (the r283 fixture shape). --chain takes
// a chain record, or a fixture object with --case <name>.
// Exit: 0 selected / chain-intact (and pre-draft gate passed
// when a draft is given), 1 none selected / chain broken or
// unknown / gate incomplete, 2 usage/IO error.
const fs = require('node:fs');
const {
  CHAIN_DIG_TEMPLATE,
  selectAnomalies,
  validateChainDig,
  renderChainDigTemplate,
  validateChainWithPreDraft,
} = require('../src/analysis/chain-dig');

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--template') args.template = true;
    else if (a === '--dig-template') args.digTemplate = true;
    else if (a.startsWith('--')) { args[a.slice(2)] = argv[i + 1]; i += 1; }
    else { args.positional = a; }
  }
  return args;
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  try {
    if (args.template) {
      process.stdout.write(CHAIN_DIG_TEMPLATE);
      return;
    }
    if (args.input) {
      const parsed = readJson(args.input);
      const sweep = Array.isArray(parsed) ? parsed : parsed.sweep;
      if (!Array.isArray(sweep)) {
        process.stderr.write('--input must be a JSON array or an object with a "sweep" array\n');
        process.exitCode = 2; return;
      }
      const options = {};
      if (args.limit !== undefined) options.limit = Number(args.limit);
      if (args['min-score'] !== undefined) options.minScore = Number(args['min-score']);
      const result = selectAnomalies(sweep, options);
      if (args.digTemplate) {
        process.stdout.write(result.selected.map(renderChainDigTemplate).join('\n'));
        if (result.selected.length === 0) process.stdout.write(`${result.note}\n`);
      } else {
        process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      }
      process.exitCode = result.selected.length > 0 ? 0 : 1;
      return;
    }
    if (args.chain) {
      const parsed = readJson(args.chain);
      let chain = parsed;
      if (parsed && typeof parsed === 'object' && !parsed.candidate) {
        if (!args.case || !parsed[args.case]) {
          const names = Object.keys(parsed).filter(
            (k) => parsed[k] && typeof parsed[k] === 'object' && parsed[k].candidate,
          );
          process.stderr.write(`--case must name one of: ${names.join(', ')}\n`);
          process.exitCode = 2; return;
        }
        chain = parsed[args.case];
      }
      let result;
      if (args.draft) {
        const draftText = fs.readFileSync(args.draft, 'utf8');
        const ledger = args['audit-duplicate'] ? readJson(args['audit-duplicate']) : undefined;
        result = validateChainWithPreDraft(chain, draftText, ledger);
      } else {
        result = validateChainDig(chain);
      }
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      process.exitCode = result.ok ? 0 : 1;
      return;
    }
    process.stderr.write(
      'usage: --template | --input <sweep.json> [--limit 1-3] [--min-score n] [--dig-template]'
      + ' | --chain <chain.json> [--case <name>] [--draft <draft.md> --audit-duplicate <ledger.json>]\n',
    );
    process.exitCode = 2;
  } catch (error) {
    process.stderr.write(`chain-dig failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
