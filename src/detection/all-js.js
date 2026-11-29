// Shared-parse multi-detector `all-js` (Phase 5, round 120).
//
// The 13 JavaScript parser-based detectors each parse a record
// before analyzing it, so a run of all 13 over one corpus paid for
// 13 parses of every record. Round 120 measured that cost: on the
// repo's own 201 JavaScript files the 13 single-detector runs took
// 10,399.9 ms of analyzer time (parse included, ~800 ms each),
// while the raw Acorn parse of the whole corpus is 265.0 ms.
// `all-js` validates and parses each record ONCE and runs all 13
// configs over the SAME program — one parse, 13 analyses —
// cutting the 13-detector wall time to ~3,900 ms on that corpus
// (see `docs/performance-v1.md`).
//
// Sharing one AST across configs is safe because the analyzer
// never mutates it: `TaintAnalyzer` reads nodes and builds its own
// scope and finding state (there is no `node.x =` assignment in
// `taint-engine.js`). The equivalence is pinned, not assumed: the
// determinism test requires `all-js` output to equal the
// concatenation of the 13 single-detector outputs, in the same
// fixed config order, on the same records.
//
// Semantics that differ from the concatenation, by design:
// - A record that fails validation or parsing is skipped ONCE
//   (skipped 1, one error naming `all-js`), not once per detector.
// - A record on which ONE config throws (a detector bug — this
//   used to be tainted-redos on 4 repo-corpus records, fixed in
//   round 122; the isolation is now a safety net, pinned with a
//   synthetic throwing config in tests/determinism.test.js) is
//   still scanned by the other 12 configs; it counts once in
//   `skipped` (records not FULLY scanned) and the failing
//   config's error is recorded. In a single-detector run that
//   record would count in that detector's own `skipped` only.
// - The batch `{ tool, results }` convention is the same as a
//   single detector (the batch tool is forced as discovery_tool).
// - `all-js` is a JavaScript-only pseudo-detector: the regex
//   detectors, the Solidity/Python/PHP detectors, and the AI
//   verifier are NOT part of it. It exists for the operator who
//   wants the whole JavaScript taint battery in one pass, e.g.
//   `sentinel detect --detector all-js --input <record.json>`.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const { normalizeRawFinding } = require('./normalized-record');
const { parseJavaScript, JSParseError } = require('./js-parser');
const {
  MAX_FINDINGS_PER_RECORD,
  scanParsedRecord,
  validateRecordForScan,
} = require('./taint-engine');

// The 13 JavaScript parser-based detector configs, in the canonical
// order the SKILL lists them. Each module exports its CONFIG (round
// 120) so this module can reuse it instead of duplicating it.
const JS_DETECTOR_MODULES = [
  './tainted-deserialize',
  './tainted-command-execution',
  './tainted-sql',
  './tainted-xss',
  './tainted-ssti',
  './tainted-path-traversal',
  './tainted-ssrf',
  './tainted-ldap',
  './tainted-xpath',
  './tainted-open-redirect',
  './tainted-xxe',
  './tainted-redos',
  './tainted-prototype-pollution',
];

const ALL_JS_CONFIGS = JS_DETECTOR_MODULES.map((modulePath) => require(modulePath).CONFIG);
const ALL_JS_DETECTOR_NAMES = ALL_JS_CONFIGS.map((config) => config.detectorName);

// Build the detector envelope for a list of taint configs: the
// same envelope `createTaintDetector` in `taint-engine.js` gives
// one config — detector(input, defaults) -> { findings, skipped,
// errors } — except each record is validated and parsed once and
// every config analyzes the same program. A batch record
// `{ tool, results: [...] }` scans each result with the batch tool
// forced as discovery_tool (the stub convention); any other object
// is treated as a single content record. A non-object input throws
// DETECTOR_INVALID_INPUT. Bad records are counted in `skipped`,
// never thrown.
function createMultiTaintDetector(configs, detectorName) {
  function detector(input, defaults) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new Error('DETECTOR_INVALID_INPUT: detector input must be an object (a content record or a { tool, results } batch).');
    }
    let records;
    let tool;
    if (Array.isArray(input.results)) {
      if (input.tool !== undefined && input.tool !== null && !(typeof input.tool === 'string' && input.tool.trim() !== '')) {
        throw new Error('DETECTOR_INVALID_INPUT: batch tool must be a non-empty string when present.');
      }
      records = input.results;
      tool = typeof input.tool === 'string' && input.tool.trim() !== '' ? input.tool : undefined;
    } else {
      records = [input];
      tool = undefined;
    }

    const findings = [];
    const errors = [];
    let skipped = 0;
    // Findings are bucketed per config and concatenated at the end,
    // so the returned order is detector-major — exactly the
    // concatenation of the 13 single-detector runs in the canonical
    // config order (pinned by the determinism test). Errors stay in
    // execution (record-major) order; validation/parse errors name
    // `all-js` while per-config errors name their own detector.
    const buckets = configs.map(() => []);
    for (const record of records) {
      try {
        if (!record || typeof record !== 'object' || Array.isArray(record)) {
          throw new Error(`${detectorName}: each record must be an object with a "content" string.`);
        }
        const source = validateRecordForScan(detectorName, record);
        let program;
        try {
          program = parseJavaScript(record.content);
        } catch (error) {
          if (error instanceof JSParseError) {
            throw new Error(`${detectorName}: failed to parse content as JavaScript: ${error.message}`);
          }
          throw error;
        }
        // One config failing on a record (a detector bug — before
        // round 122 this was tainted-redos crashing on 4 records
        // of the repo corpus, see docs/performance-v1.md) must not
        // eat the other configs' findings for that record, so each
        // config runs in its own try. `skipped` counts records that
        // were not FULLY scanned: a validation/parse failure, or at
        // least one config failure — once per record, not once per
        // config.
        let recordIncomplete = false;
        for (let i = 0; i < configs.length; i += 1) {
          const config = configs[i];
          try {
            const { rawFindings, truncated } = scanParsedRecord(config, record, program, source);
            for (const raw of rawFindings) {
              if (tool) raw.discovery_tool = tool;
              buckets[i].push(normalizeRawFinding(raw, defaults));
            }
            if (truncated > 0) {
              errors.push(`${config.detectorName}: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
            }
          } catch (error) {
            recordIncomplete = true;
            errors.push(error instanceof Error ? error.message : String(error));
          }
        }
        if (recordIncomplete) skipped += 1;
      } catch (error) {
        skipped += 1;
        errors.push(error instanceof Error ? error.message : String(error));
      }
    }
    for (const bucket of buckets) findings.push(...bucket);
    return { findings, skipped, errors };
  }
  return detector;
}

const allJsDetector = createMultiTaintDetector(ALL_JS_CONFIGS, 'all-js');

module.exports = {
  allJsDetector,
  createMultiTaintDetector,
  ALL_JS_CONFIGS,
  ALL_JS_DETECTOR_NAMES,
};
