#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('diff-priority.cjs'); // r324 emergency-stop freeze
// Diff-first audit prioritization CLI (round 284). Local only: the
// repo must already be on disk and both pins must already exist in
// it — this script never fetches, clones, or touches the network.
// A pin that does not resolve locally is fail-closed (status
// 'missing-pin', exit 1), an empty diff is stated honestly
// (status 'empty-diff', exit 1), a ranked list exits 0, usage/IO
// errors exit 2.
const fs = require('node:fs');
const { execFileSync } = require('node:child_process');
const {
  prioritizeDiff,
  renderPriorityMarkdown,
} = require('../src/analysis/diff-priority');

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

function git(repo, gitArgs) {
  return execFileSync('git', ['-C', repo, ...gitArgs], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
}

function pinExists(repo, pin) {
  try {
    git(repo, ['rev-parse', '--verify', '--quiet', `${pin}^{commit}`]);
    return true;
  } catch {
    return false;
  }
}

function emit(result, format) {
  if (format === 'markdown') {
    process.stdout.write(renderPriorityMarkdown(result));
  } else {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  }
  process.exitCode = result.status === 'ok' ? 0 : 1;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const format = args.format || 'json';
  if (!['json', 'markdown'].includes(format)) {
    process.stderr.write('--format must be json or markdown\n');
    process.exitCode = 2;
    return;
  }
  try {
    if (args.repo) {
      if (!args.base || !args.head) {
        emit(prioritizeDiff({ basePin: args.base, headPin: args.head, diff: '' }), format);
        return;
      }
      for (const [label, pin] of [['base', args.base], ['head', args.head]]) {
        if (!pinExists(args.repo, pin)) {
          emit({
            status: 'missing-pin',
            basePin: args.base,
            headPin: args.head,
            priorities: [],
            summary: { files: 0, items: 0 },
            note: `fail-closed: ${label} pin "${pin}" does not resolve to a commit in the local repo `
              + `${args.repo}; no fetch is attempted and no priority list is produced.`,
          }, format);
          return;
        }
      }
      const diff = git(args.repo, ['diff', '--unified=3', '--find-renames', args.base, args.head]);
      emit(prioritizeDiff({ basePin: args.base, headPin: args.head, diff }), format);
      return;
    }
    if (args['diff-file']) {
      const diff = fs.readFileSync(args['diff-file'], 'utf8');
      emit(prioritizeDiff({ basePin: args.base, headPin: args.head, diff }), format);
      return;
    }
    process.stderr.write(
      'usage: --repo <local-repo> --base <audit-pin> --head <pin> [--format json|markdown]\n'
      + '       --diff-file <diff.patch> --base <audit-pin> --head <pin> [--format json|markdown]\n',
    );
    process.exitCode = 2;
  } catch (error) {
    process.stderr.write(`diff-priority failed: ${error.message}\n`);
    process.exitCode = 2;
  }
}

if (require.main === module) main();
