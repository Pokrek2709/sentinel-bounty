require('./freeze-gate.cjs').freezeGate('bench-detect.cjs'); // r324 emergency-stop freeze
// Detect-pipeline benchmark (round 120).
//
// Measures the detect pipeline on a fixed, reproducible corpus —
// the repo's own JavaScript files — so before/after numbers for an
// optimization can be compared on the same input. No I/O besides
// reading the corpus and writing stdout; no network; no detector
// semantics change.
//
//   node scripts/bench-detect.cjs [--reps N] [--equivalence]
//
// --reps N        median of N repetitions per phase (default 3).
// --equivalence   also run the 13 single JavaScript detectors and
//                 require their concatenated findings to equal the
//                 `all-js` findings byte-for-byte (JSON), printing
//                 the counts either way. Exit code 1 on mismatch.
//
// Phases (all wall time, median of reps):
//   acorn-raw     raw vendored Acorn parse of the whole corpus
//   adapter       parseJavaScript (Acorn + adapter) of the corpus
//   singles       13 single detectors, each over the whole corpus
//   all-js        the shared-parse multi-detector over the corpus
//   all-js-copy   all-js via runDetector (defensive-copy overhead)
//   report-json / report-markdown / report-summary
//                 generateReport over the all-js findings
// Determinism: two full all-js passes must hash identically, and
// the JSON report rendered twice with a fixed generatedAt must be
// byte-identical. Heap at the end is process.memoryUsage().
//
// Timings are machine-dependent (this VM is shared and noisy —
// re-run and compare medians, not single samples). The corpus is
// fixed, so the RELATIVE numbers (adapter vs raw parse, all-js vs
// singles) are the comparable figures. Round-120 baseline on this
// VM (2026-11-29, medians): acorn-raw 265.0 ms, adapter 605.6 ms
// (round-119 adapter), singles 10,399.9 ms, all-js n/a (new),
// report-json 73.9 ms, report-markdown 24.0 ms,
// report-summary 3.3 ms; findings 933 over 201 files.
// After the round-120 adapter rewrite and `all-js`, see
// docs/performance-v1.md.
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const { parseJavaScript } = require(path.join(ROOT, 'src/detection/js-parser'));
const acorn = require(path.join(ROOT, 'vendor/acorn/acorn.js'));
const { getDetector, runDetector } = require(path.join(ROOT, 'src/detection/detector'));
const { ALL_JS_DETECTOR_NAMES } = require(path.join(ROOT, 'src/detection/all-js'));
const { generateReport } = require(path.join(ROOT, 'src/report/generator'));

const DEFAULTS = Object.freeze({
  session_id: 'bench-detect',
  target_id: 'bench-detect',
  asset_id: 'bench-detect',
});
const REPORT_OPTIONS = Object.freeze({
  programName: 'bench-detect',
  generatedAt: '2026-11-29T00:00:00.000Z',
});

function collectFiles() {
  const out = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === 'vendor' || entry.name === 'node_modules') continue;
        walk(full);
      } else if (entry.isFile() && (full.endsWith('.js') || full.endsWith('.cjs'))) {
        out.push(full);
      }
    }
  }
  for (const dir of ['src', 'bin', 'scripts', 'tests']) walk(path.join(ROOT, dir));
  out.sort();
  return out;
}

function median(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function timed(fn) {
  const start = process.hrtime.bigint();
  const result = fn();
  const end = process.hrtime.bigint();
  return { ms: Number(end - start) / 1e6, result };
}

function main() {
  const args = process.argv.slice(2);
  let reps = 3;
  let equivalence = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--reps') reps = Math.max(1, Number.parseInt(args[i + 1], 10) || 3);
    if (args[i] === '--equivalence') equivalence = true;
  }

  const files = collectFiles();
  const records = files.map((file) => ({
    content: fs.readFileSync(file, 'utf8'),
    source: path.relative(ROOT, file),
    language: 'javascript',
  }));
  const totalChars = records.reduce((sum, record) => sum + record.content.length, 0);
  const input = { tool: 'bench-detect', results: records };
  console.log(`corpus: ${records.length} files, ${totalChars.toLocaleString('en-US')} chars, reps=${reps}`);

  const acornSamples = [];
  const adapterSamples = [];
  const singlesSamples = [];
  const allJsSamples = [];
  const copySamples = [];
  const reportJsonSamples = [];
  const reportMarkdownSamples = [];
  const reportSummarySamples = [];
  const perDetector = new Map();
  let allJsFindings = null;
  let singlesFindings = null;
  let singlesSkipped = 0;

  for (let rep = 0; rep < reps; rep += 1) {
    acornSamples.push(timed(() => {
      for (const record of records) {
        try { acorn.parse(record.content, { ecmaVersion: 'latest', locations: true, sourceType: 'module' }); }
        catch { acorn.parse(record.content, { ecmaVersion: 'latest', locations: true, sourceType: 'script', allowReturnOutsideFunction: true }); }
      }
    }).ms);
    adapterSamples.push(timed(() => {
      for (const record of records) parseJavaScript(record.content);
    }).ms);

    const singles = [];
    const singlesTimed = timed(() => {
      for (const name of ALL_JS_DETECTOR_NAMES) {
        const { detector } = getDetector(name);
        const run = timed(() => detector(input, DEFAULTS));
        if (rep === 0) perDetector.set(name, { ms: run.ms, findings: run.result.findings.length });
        singles.push(run.result);
      }
    });
    if (rep === 0) {
      singlesFindings = singles.flatMap((run) => run.findings);
      singlesSkipped = singles.reduce((sum, run) => sum + run.skipped, 0);
    }
    singlesSamples.push(singlesTimed.ms);

    const allJsRun = timed(() => {
      const { detector } = getDetector('all-js');
      return detector(input, DEFAULTS);
    });
    allJsSamples.push(allJsRun.ms);
    if (rep === 0) allJsFindings = allJsRun.result.findings;

    const { detector: allJsFn } = getDetector('all-js');
    copySamples.push(timed(() => runDetector(allJsFn, input, DEFAULTS)).ms);

    reportJsonSamples.push(timed(() => generateReport(allJsFindings, { ...REPORT_OPTIONS, format: 'json' })).ms);
    reportMarkdownSamples.push(timed(() => generateReport(allJsFindings, { ...REPORT_OPTIONS, format: 'markdown' })).ms);
    reportSummarySamples.push(timed(() => generateReport(allJsFindings, { ...REPORT_OPTIONS, format: 'summary' })).ms);
  }

  const acornMs = median(acornSamples);
  const adapterMs = median(adapterSamples);
  const singlesMs = median(singlesSamples);
  const allJsMs = median(allJsSamples);
  const copyMs = median(copySamples);
  console.log(`acorn-raw       ${acornMs.toFixed(1)} ms`);
  console.log(`adapter         ${adapterMs.toFixed(1)} ms (adapter overhead ${(((adapterMs - acornMs) / acornMs) * 100).toFixed(1)}% over raw Acorn)`);
  console.log(`singles (13x)   ${singlesMs.toFixed(1)} ms`);
  console.log(`all-js          ${allJsMs.toFixed(1)} ms (${(singlesMs / allJsMs).toFixed(2)}x vs singles)`);
  console.log(`all-js-copy     ${copyMs.toFixed(1)} ms (runDetector copy overhead ${(((copyMs - allJsMs) / allJsMs) * 100).toFixed(1)}%)`);
  console.log(`report-json     ${median(reportJsonSamples).toFixed(1)} ms`);
  console.log(`report-markdown ${median(reportMarkdownSamples).toFixed(1)} ms`);
  console.log(`report-summary  ${median(reportSummarySamples).toFixed(1)} ms`);
  console.log(`findings: all-js ${allJsFindings.length}${singlesFindings ? `, singles ${singlesFindings.length}` : ''}`);
  if (perDetector.size > 0) {
    for (const [name, { ms, findings }] of perDetector) {
      console.log(`  ${name}: ${ms.toFixed(1)} ms, ${findings} findings`);
    }
  }

  // Determinism: two full all-js passes must hash identically.
  const { detector: allJsFn } = getDetector('all-js');
  const pass1 = runDetector(allJsFn, input, DEFAULTS);
  const pass2 = runDetector(allJsFn, input, DEFAULTS);
  const hash1 = crypto.createHash('sha256').update(JSON.stringify(pass1.findings)).digest('hex');
  const hash2 = crypto.createHash('sha256').update(JSON.stringify(pass2.findings)).digest('hex');
  const detectDeterministic = hash1 === hash2;
  console.log(`determinism: two all-js passes ${detectDeterministic ? 'BYTE-IDENTICAL' : 'DIFFER'} (sha256 ${hash1.slice(0, 16)})`);
  const report1 = generateReport(pass1.findings, { ...REPORT_OPTIONS, format: 'json' });
  const report2 = generateReport(pass2.findings, { ...REPORT_OPTIONS, format: 'json' });
  const reportDeterministic = report1 === report2;
  console.log(`determinism: JSON report twice ${reportDeterministic ? 'BYTE-IDENTICAL' : 'DIFFERS'} (${report1.length.toLocaleString('en-US')} bytes)`);

  let equivalent = null;
  if (equivalence) {
    equivalent = JSON.stringify(singlesFindings) === JSON.stringify(allJsFindings);
    console.log(`equivalence: all-js == singles concatenation: ${equivalent} (singles skipped ${singlesSkipped})`);
  }

  const heapMiB = process.memoryUsage().heapUsed / 1024 / 1024;
  console.log(`heap at end: ${heapMiB.toFixed(1)} MiB`);

  if (!detectDeterministic || !reportDeterministic || (equivalence && !equivalent)) process.exitCode = 1;
}

main();
