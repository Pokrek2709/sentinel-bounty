#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('team-pattern-ledger.cjs'); // r324 emergency-stop freeze
// Team-pattern ledger CLI (round 287). Local only: reads/writes a
// ledger JSON already on disk; never fetches or touches the
// network. Default ledger is the seeded
// knowledge/team-pattern-ledger.json (Maxy / Exponent / Chainlink
// cases). Query before recon; add after a round, dry-run first.
//
//   node scripts/team-pattern-ledger.cjs --template
//   node scripts/team-pattern-ledger.cjs [--ledger <path>]
//     [--program maxy] [--class missing-code-check]
//     [--kind config-vs-claim] [--area sdk] [--tag oracle]
//     [--limit <n>] [--format json|markdown]
//   node scripts/team-pattern-ledger.cjs --validate [--ledger <path>]
//   node scripts/team-pattern-ledger.cjs --add <entry.json>
//     [--ledger <path>] [--write] [--supersede]
//
// Exit 0 ok (including duplicate no-op), 1 conflict declared and
// not written, 2 usage/IO/validation. --add without --write is a
// dry run: it reports the action and changes nothing on disk.
const fs = require('node:fs');
const path = require('node:path');
const {
  LEDGER_TEMPLATE,
  parseLedger,
  addEntry,
  queryLedger,
  renderLedgerMarkdown,
} = require('../src/analysis/team-pattern-ledger');

const DEFAULT_LEDGER = path.join(__dirname, '..', 'knowledge', 'team-pattern-ledger.json');
const VALUE_FLAGS = new Set([
  'ledger', 'program', 'class', 'kind', 'area', 'tag', 'limit', 'format', 'add',
]);
const BOOL_FLAGS = new Set(['template', 'validate', 'write', 'supersede']);

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) throw new Error(`unexpected argument "${arg}"`);
    const name = arg.slice(2);
    if (BOOL_FLAGS.has(name)) args[name] = true;
    else if (VALUE_FLAGS.has(name)) {
      if (argv[i + 1] === undefined) throw new Error(`--${name} needs a value`);
      args[name] = argv[i + 1];
      i += 1;
    } else throw new Error(`unknown flag --${name}`);
  }
  return args;
}

function readLedger(file) {
  return parseLedger(fs.readFileSync(file, 'utf8'));
}

function writeLedger(file, ledger) {
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(ledger, null, 2)}\n`);
  fs.renameSync(tmp, file);
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.template) {
    process.stdout.write(LEDGER_TEMPLATE);
    return;
  }
  const ledgerPath = args.ledger || DEFAULT_LEDGER;
  const ledger = readLedger(ledgerPath);

  if (args.validate) {
    process.stdout.write(`${JSON.stringify({
      ledger: ledgerPath, valid: true, entries: ledger.entries.length,
      programs: [...new Set(ledger.entries.map((e) => e.program))].sort(),
    }, null, 2)}\n`);
    return;
  }

  if (args.add) {
    const entry = JSON.parse(fs.readFileSync(args.add, 'utf8'));
    const result = addEntry(ledger, entry, { supersede: Boolean(args.supersede) });
    const written = Boolean(args.write) && result.action !== 'conflict'
      && result.action !== 'duplicate';
    if (written) writeLedger(ledgerPath, result.ledger);
    process.stdout.write(`${JSON.stringify({
      action: result.action,
      written,
      dry_run: !args.write,
      entry: result.entry,
      conflicts: result.conflicts,
      entries: result.ledger.entries.length,
    }, null, 2)}\n`);
    if (result.action === 'conflict') process.exit(1);
    return;
  }

  const result = queryLedger(ledger, {
    program: args.program,
    bugClass: args.class,
    patternKind: args.kind,
    area: args.area,
    tag: args.tag,
    limit: args.limit === undefined ? undefined : Number(args.limit),
  });
  if (args.format === 'markdown') process.stdout.write(renderLedgerMarkdown(result));
  else if (args.format === undefined || args.format === 'json') {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else throw new Error(`--format must be json|markdown, got "${args.format}"`);
}

try {
  main();
} catch (err) {
  process.stderr.write(`${err.message}\n`);
  process.exit(2);
}
