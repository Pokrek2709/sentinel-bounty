#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('text-sweep-fallback.cjs'); // r324 emergency-stop freeze
// Text-sweep fallback CLI (round 321). Offline: reads a JSON
// record { target, pin:{source,ref?,recordedAt}, files:[...],
// patterns?:[{id,pattern,flags?}] }. Each file is pinned by
// sha256; bytes come from inline `content` or from `contentFile`
// (a local path relative to the record file) whose bytes are
// hashed and compared against the pin — mismatch or a missing
// contentFile is unreachable, fail-closed, never credited.
// With `patterns`, runs the fallback text search over the
// hash-verified files only; without, classifies the recorded
// sweep/text-review evidence. Prints JSON (or markdown with
// --markdown). Exit 0 when coverage is claimable at the
// classified mode (sweep-penuh/sweep-teks over every pinned
// file), 1 when 0-invokasi/invalid, 2 usage/IO.
const fs = require('node:fs');
const path = require('node:path');
const {
  classifySweep,
  runTextSweep,
  renderSweepMarkdown,
} = require('../src/analysis/text-sweep-fallback.js');

function main(argv) {
  let input = null;
  let markdown = false;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--input') input = argv[++i];
    else if (argv[i] === '--markdown') markdown = true;
    else {
      console.error(`unknown argument: ${argv[i]}`);
      return 2;
    }
  }
  if (!input) {
    console.error('usage: text-sweep-fallback.cjs --input <record.json> [--markdown]');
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
    const baseDir = path.dirname(path.resolve(input));
    const files = (Array.isArray(record.files) ? record.files : []).map((file) => {
      if (!file || typeof file !== 'object' || !file.contentFile) return file;
      const { contentFile, ...rest } = file;
      try {
        return {
          ...rest,
          content: fs.readFileSync(path.resolve(baseDir, contentFile), 'utf8'),
        };
      } catch {
        // Bytes never obtained: keep the pin, credit nothing.
        return rest;
      }
    });
    const prepared = { ...record, files };
    const result = Array.isArray(record.patterns) && record.patterns.length > 0
      ? runTextSweep(prepared, record.patterns)
      : classifySweep(prepared);
    if (markdown) console.log(renderSweepMarkdown(result));
    else console.log(JSON.stringify(result, null, 2));
    return result.canClaimCoverage ? 0 : 1;
  } catch (err) {
    console.error(err.message);
    return 1;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
module.exports = { main };
