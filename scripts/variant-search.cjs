'use strict';
require('./freeze-gate.cjs').freezeGate('variant-search.cjs'); // r324 emergency-stop freeze

// Variant search CLI (round 226): sibling/variant pass over source
// already on disk. Local files only — no network, no target, no
// fetching. Output is a candidate list for manual review; a
// candidate is never a finding (docs/variant-search-v1.md).
//
// Usage:
//   node scripts/variant-search.cjs --shape <shape> <path...>
//   node scripts/variant-search.cjs --seed <file>:<line> [--guard <profile>] <path...>
//   node scripts/variant-search.cjs --regex <regex> [--guard <profile>] <path...>
//   node scripts/variant-search.cjs --list-shapes
// Options: --json, --include-seed, --exact (seed line literal),
//          --context <n>
//
// Paths are files or directories (searched recursively for
// .sol/.js/.mjs/.cjs/.ts/.php, skipping node_modules and .git).
// The seed pin is excluded from candidates unless --include-seed.

const fs = require('node:fs');
const path = require('node:path');

const {
  PATTERN_SHAPES,
  GUARD_SIGNALS,
  searchVariants,
  formatCandidates,
  languageOf,
} = require('../src/analysis/variant-search');

const EXTENSIONS = new Set(['.sol', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.php']);
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 2000;

function usageError(message) {
  console.error(`variant-search: ${message}`);
  console.error('usage: node scripts/variant-search.cjs '
    + '(--shape <shape> | --seed <file>:<line> | --regex <regex>) '
    + '[--guard <profile>] [--exact] [--include-seed] [--json] '
    + '[--context <n>] <path...>');
  process.exit(2);
}

function parseArgs(argv) {
  const opts = { paths: [], json: false, includeSeed: false, exact: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const take = () => {
      i += 1;
      if (i >= argv.length) usageError(`${arg} needs a value`);
      return argv[i];
    };
    if (arg === '--shape') opts.shape = take();
    else if (arg === '--seed') opts.seed = take();
    else if (arg === '--regex') opts.regex = take();
    else if (arg === '--guard') opts.guard = take();
    else if (arg === '--context') opts.context = Number(take());
    else if (arg === '--json') opts.json = true;
    else if (arg === '--include-seed') opts.includeSeed = true;
    else if (arg === '--exact') opts.exact = true;
    else if (arg === '--list-shapes') opts.listShapes = true;
    else if (arg.startsWith('--')) usageError(`unknown option ${arg}`);
    else opts.paths.push(arg);
  }
  return opts;
}

function collectFiles(paths) {
  const files = [];
  const visit = (target) => {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target)) {
      usageError(`refusing non-local path: ${target}`);
    }
    const stat = fs.statSync(target);
    if (stat.isDirectory()) {
      for (const entry of fs.readdirSync(target, { withFileTypes: true })) {
        if (entry.name === 'node_modules' || entry.name === '.git') continue;
        visit(path.join(target, entry.name));
      }
    } else if (EXTENSIONS.has(path.extname(target).toLowerCase())
      && stat.size <= MAX_FILE_BYTES) {
      files.push(target);
    }
  };
  for (const target of paths) visit(target);
  return files.slice(0, MAX_FILES);
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.listShapes) {
    for (const [name, shape] of Object.entries(PATTERN_SHAPES)) {
      console.log(`${name} [${shape.language}] guard=${shape.guardProfile || 'none'} — ${shape.description}`);
    }
    console.log(`guard profiles: ${Object.keys(GUARD_SIGNALS).join(', ')}`);
    return;
  }
  const modes = ['shape', 'seed', 'regex'].filter((k) => opts[k] !== undefined);
  if (modes.length !== 1) usageError('exactly one of --shape, --seed, --regex is required');
  if (opts.paths.length === 0) usageError('at least one search path is required');
  if (opts.guard !== undefined && !GUARD_SIGNALS[opts.guard]) {
    usageError(`unknown guard profile ${opts.guard}; known: ${Object.keys(GUARD_SIGNALS).join(', ')}`);
  }

  let pattern;
  let seedPin = null;
  if (opts.shape !== undefined) {
    pattern = { shape: opts.shape };
    if (opts.guard) pattern.guardProfile = opts.guard;
  } else if (opts.regex !== undefined) {
    pattern = { regex: opts.regex, guardProfile: opts.guard || null };
  } else {
    const match = /^(.*):(\d+)$/.exec(opts.seed);
    if (!match) usageError('--seed must be <file>:<line>');
    const [, seedFile, seedLineText] = match;
    const seedLine = Number(seedLineText);
    const lines = fs.readFileSync(seedFile, 'utf8').split('\n');
    if (seedLine < 1 || seedLine > lines.length) {
      usageError(`seed line ${seedLine} outside ${seedFile} (1-${lines.length})`);
    }
    pattern = {
      seedLine: lines[seedLine - 1],
      mode: opts.exact ? 'exact' : 'structural',
      language: languageOf(seedFile),
      guardProfile: opts.guard || null,
    };
    seedPin = { file: seedFile, line: seedLine };
  }

  const files = collectFiles(opts.paths);
  if (files.length === 0) usageError('no searchable source files under the given paths');
  const sources = files.map((file) => ({ file, content: fs.readFileSync(file, 'utf8') }));
  const result = searchVariants(sources, {
    pattern,
    seedPin,
    includeSeed: opts.includeSeed,
    contextLines: opts.context === undefined ? 2 : opts.context,
  });
  console.log(opts.json ? JSON.stringify(result, null, 2) : formatCandidates(result));
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(`variant-search: ${error.message}`);
    process.exit(2);
  }
}
