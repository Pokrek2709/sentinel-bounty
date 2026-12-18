#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('actor-trust-map.cjs'); // r324 emergency-stop freeze
// Actor trust map CLI (round 285). Local only: reads a structured
// JSON input and/or a source file already on disk; never fetches,
// clones, or touches the network. Exit 0 when the map is complete
// with only clean/by-design cells, 1 when any cell is flagged or
// any expected actor is unknown/needs-evidence, 2 on usage/IO error.
const fs = require('node:fs');
const {
  buildActorTrustMap,
  renderTrustMapMarkdown,
} = require('../src/analysis/actor-trust-map');

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        args[key] = argv[i + 1];
        i += 1;
      } else {
        args[key] = true;
      }
    }
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.input && !args.source) {
    process.stderr.write(
      'usage: actor-trust-map.cjs --input <actors.json> [--source <file.sol>]'
      + ' [--format json|markdown]\n',
    );
    process.exit(2);
  }
  let input = { actors: [] };
  if (args.input) input = JSON.parse(fs.readFileSync(args.input, 'utf8'));
  if (args.source) input = { ...input, source: fs.readFileSync(args.source, 'utf8') };
  const result = buildActorTrustMap(input);
  if (args.format === 'markdown') process.stdout.write(renderTrustMapMarkdown(result));
  else process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exit(result.status === 'clean' || result.status === 'by-design' ? 0 : 1);
}

try {
  main();
} catch (err) {
  process.stderr.write(`${err.message}\n`);
  process.exit(2);
}
