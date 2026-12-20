// Pluggable detector interface (Phase 5, round 51): the CONTRACT a
// finding detector must satisfy, plus the built-in stub detector and
// a safe loader for custom detector modules.
//
// This round does NOT build a real detector and does NOT invoke a
// scanner. It defines the interface so a real detector can be
// plugged in later, mirroring what round 50 did for AI verdicts:
// the stub detector (round 31) becomes the reference implementation
// of the contract, and `sentinel detect` runs any conforming
// detector over a local input record.
//
// The interface contract:
//   A detector is a SYNCHRONOUS function
//     detector(input, defaults) -> { findings, skipped, errors }
//   where `input` is a raw detector-input record — the shape
//   `normalizeRawFinding()` accepts (a raw finding-shaped object:
//   finding_id, title, vulnerability_type, description,
//   steps_to_reproduce, impact, remediation, severity or
//   cvss_score, plus optional evidence/references/cwe_id/...) —
//   or a BATCH record `{ tool, results: [ <raw>, ... ] }` (the
//   shape of the round-31 stub fixtures), and `defaults` is the
//   `{ session_id, target_id, asset_id }` fallback object from
//   `normalizeRawFinding()` (a detector that needs those ids must
//   take them from `defaults`, never invent them). The return value
//   is an envelope: `findings` is an array of NORMALIZED finding
//   records (the shape the validator expects — every finding is
//   re-normalized on validation, so a detector that returns a
//   non-conformant finding is refused, not silently repaired),
//   `skipped` is a non-negative integer counting raw inputs that
//   failed normalization, and `errors` is an array of strings
//   naming each skipped input's failure. The function must return
//   its result synchronously: a detector that returns a Promise is
//   refused as an invalid result, because the pipeline is
//   synchronous and deterministic — an async detector belongs to a
//   future round or to an adapter that pre-computes findings.
//
//   A detector MUST NOT: make network requests; write anywhere
//   outside its own return value; or invent data — normalization
//   never invents a field, so a finding can only cite evidence
//   present in the input record. A detector that needs to drop a
//   bad input counts it in `skipped` with the error recorded,
//   exactly as the stub does; it never aborts the run over one bad
//   record, and never pads a finding to make it pass.
//
// The built-in stub detector is the default detector: it
// normalizes its input record(s) through `normalizeRawFinding()`
// and nothing else — it performs NO detection against any target.
// A single raw record yields one finding (or one skip); a batch
// record yields one finding per well-formed result, with the
// batch `tool` recorded as `discovery_tool` on every finding (the
// fixture-level tool is authoritative, as in round 31). The stub
// is used when a detector is requested without naming a custom
// module (`--detector stub`, or the string 'stub' in code).
//
// Loader safety (loadDetector): a detector module is loaded only
// from inside the skill directory. An absolute path must resolve
// inside the skill root; a relative path is resolved under the
// skill root. The file itself must not be a symlink, and its
// realpath must stay inside the real skill root (so a symlinked
// parent directory cannot smuggle in a file from outside). The
// module's export must be a function, or an object with a `detect`
// function; anything else is refused with a named error, and the
// module is never executed beyond its top-level require. That
// top-level code DOES run on load — the loader validates the export
// shape but cannot sandbox it — so only load detector modules from
// authors you trust, exactly as you would trust any other code in
// the skill directory.
//
// A detector that throws, or returns a result that fails
// validation, is caught, never crashes the caller: `runDetector`
// returns an error envelope (`findings: []`, `skipped: 0`, the
// failure in `errors`, and the `error` field set).
//
// Node stdlib only. No network requests, no scanner, no live data.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { normalizeRawFinding } = require('./normalized-record');
const { secretScanDetector } = require('./secret-scan');
const { dangerousCallDetector } = require('./dangerous-call');
const { insecureCryptoDetector } = require('./insecure-crypto');
const { hardcodedCredentialDetector } = require('./hardcoded-credential');
const { insecureTransportDetector } = require('./insecure-transport');
const { taintedDeserializeDetector } = require('./tainted-deserialize');
const { taintedCommandExecutionDetector } = require('./tainted-command-execution');
const { taintedSqlDetector } = require('./tainted-sql');
const { taintedXssDetector } = require('./tainted-xss');
const { taintedSstiDetector } = require('./tainted-ssti');
const { taintedPathTraversalDetector } = require('./tainted-path-traversal');
const { taintedSsrfDetector } = require('./tainted-ssrf');
const { taintedLdapDetector } = require('./tainted-ldap');
const { taintedXpathDetector } = require('./tainted-xpath');
const { taintedOpenRedirectDetector } = require('./tainted-open-redirect');
const { taintedXxeDetector } = require('./tainted-xxe');
const { taintedRedosDetector } = require('./tainted-redos');
const { taintedPrototypePollutionDetector } = require('./tainted-prototype-pollution');
const { allJsDetector } = require('./all-js');
const taintedPickleDetector = require('./tainted-pickle');
const taintedIncludeDetector = require('./tainted-include');
const taintedUnserializeDetector = require('./tainted-unserialize');
const taintedPyCommandExecutionDetector = require('./tainted-py-command-execution');
const taintedPyEvalExecDetector = require('./tainted-py-eval-exec');
const taintedPySsrfDetector = require('./tainted-py-ssrf');
const taintedPyXpathDetector = require('./tainted-py-xpath');
const taintedPyLdapDetector = require('./tainted-py-ldap');
const rustUnwrapExpectDetector = require('./rust-unwrap-expect');
const rustUnsafeBlockDetector = require('./rust-unsafe-block');
const rustTransmuteDetector = require('./rust-transmute');
const rustStaticMutDetector = require('./rust-static-mut');
const rustUncheckedArithmeticDetector = require('./rust-unchecked-arithmetic');
const tsAttestorBalanceDeltaDetector = require('./ts-attestor-balance-delta');
const tsAsyncResponseSlotRaceDetector = require('./ts-async-response-slot-race');
const goUnsafePatternsDetector = require('./go-unsafe-patterns');
const goRacePatternsDetector = require('./go-race-patterns');
const mobileUnsafePatternsDetector = require('./mobile-unsafe-patterns');
const apiUnsafePatternsDetector = require('./api-unsafe-patterns');
const npmUnsafePatternsDetector = require('./npm-unsafe-patterns');
const taintedPhpCommandExecutionDetector = require('./tainted-php-command-execution');
const taintedPhpFileUploadDetector = require('./tainted-php-file-upload');
const taintedPhpSqlInjectionDetector = require('./tainted-php-sql-injection');
const taintedPhpPathTraversalDetector = require('./tainted-php-path-traversal');
const solidityReentrancyDetector = require('./solidity-reentrancy');
const solidityAccessControlDetector = require('./solidity-access-control');
const solidityUnprotectedInitializerDetector = require('./solidity-unprotected-initializer');
const solidityRoundingDetector = require('./solidity-rounding');
const solidityTxOriginDetector = require('./solidity-tx-origin');
const solidityWeakRandomnessDetector = require('./solidity-weak-randomness');
const solidityOracleDependenceDetector = require('./solidity-oracle-dependence');
const soliditySignatureReplayDetector = require('./solidity-signature-replay');
const solidityUncheckedCallDetector = require('./solidity-unchecked-call');
const solidityCrossFunctionReentrancyDetector = require('./solidity-cross-function-reentrancy');
const solidityUncheckedErc20TransferDetector = require('./solidity-unchecked-erc20-transfer');
const solidityDigestScopeDetector = require('./solidity-digest-scope');
const solidityFeeCapDetector = require('./solidity-fee-cap');
const solidityArbitraryCallDetector = require('./solidity-arbitrary-call');
const soliditySpotPriceDetector = require('./solidity-spot-price');
const solidityStrictBalanceEqualityDetector = require('./solidity-strict-balance-equality');
const solidityPushPaymentDosDetector = require('./solidity-push-payment-dos');
const solidityVoteGatedActionDetector = require('./solidity-vote-gated-action');
const solidityMissingCodeCheckDetector = require('./solidity-missing-code-check');
const solidityOracleZeroAnswerDetector = require('./solidity-oracle-zero-answer');
const solidityOracleStalenessUnderflowDetector = require('./solidity-oracle-staleness-underflow');
const solidityFlashLoanBalanceRepaymentDetector = require('./solidity-flash-loan-balance-repayment');
const solidityNoopVerifierDetector = require('./solidity-noop-verifier');
const solidityArbitraryDelegatecallDetector = require('./solidity-arbitrary-delegatecall');
const solidityParallelArrayLengthDetector = require('./solidity-parallel-array-length');

// The skill root: src/detection/detector.js sits two levels below it.
const DEFAULT_SKILL_ROOT = path.resolve(__dirname, '..', '..');

function isThenable(value) {
  return value !== null
    && (typeof value === 'object' || typeof value === 'function')
    && typeof value.then === 'function';
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

// Normalize a list of raw records into the detector envelope.
// `tool` (when a non-empty string) is forced as discovery_tool on
// every finding, so the batch-level tool is authoritative; a single
// bad record never aborts the batch — it is counted in `skipped`
// with its error recorded. Shared by the stub detector and by
// runStubDetector (round 31), so both paths normalize identically.
function runDetectorOnRecords(records, tool, defaults) {
  if (!Array.isArray(records)) {
    throw new Error('DETECTOR_INVALID_INPUT: detector input records must be an array.');
  }
  const findings = [];
  const errors = [];
  let skipped = 0;
  for (const record of records) {
    try {
      const raw = tool && isNonEmptyString(tool)
        ? { ...record, tool, discovery_tool: tool }
        : record;
      findings.push(normalizeRawFinding(raw, defaults));
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

// Validate a detector's returned envelope against the interface
// contract. Returns a normalized copy: every finding is
// re-normalized through normalizeRawFinding() (which proves it
// conforms to schemas/finding.schema.json and drops any unknown
// fields the detector smuggled in), `skipped` and `errors` are
// copied. The one exception is the optional envelope signal
// `parsedStatementCount` (PHP detectors, round 155): when present
// it must be a non-negative integer and is copied through, so the
// classifier can read it off a runDetector result; when absent it
// stays absent. Throws a named error on any violation: a Promise return,
// a non-object, findings that are not an array, a finding that
// fails re-normalization, a skipped count that is not a
// non-negative integer, or errors that are not an array of strings.
function validateDetectorResult(result) {
  if (isThenable(result)) {
    throw new Error('DETECTOR_INVALID_RESULT: detector must return a result synchronously (returned a Promise).');
  }
  if (!result || typeof result !== 'object' || Array.isArray(result)) {
    throw new Error('DETECTOR_INVALID_RESULT: detector result must be an object.');
  }
  if (!Array.isArray(result.findings)) {
    throw new Error('DETECTOR_INVALID_RESULT: detector result findings must be an array.');
  }
  if (typeof result.skipped !== 'number' || !Number.isInteger(result.skipped) || result.skipped < 0) {
    throw new Error('DETECTOR_INVALID_RESULT: detector result skipped must be a non-negative integer.');
  }
  if (!Array.isArray(result.errors) || result.errors.some((error) => typeof error !== 'string')) {
    throw new Error('DETECTOR_INVALID_RESULT: detector result errors must be an array of strings.');
  }
  const findings = [];
  for (let index = 0; index < result.findings.length; index += 1) {
    try {
      findings.push(normalizeRawFinding(result.findings[index], {}));
    } catch (error) {
      throw new Error(`DETECTOR_INVALID_RESULT: finding at index ${index} is not a valid normalized finding: ${error.message}`);
    }
  }
  const validated = { findings, skipped: result.skipped, errors: [...result.errors] };
  if (result.parsedStatementCount !== undefined) {
    if (typeof result.parsedStatementCount !== 'number' || !Number.isInteger(result.parsedStatementCount) || result.parsedStatementCount < 0) {
      throw new Error('DETECTOR_INVALID_RESULT: detector result parsedStatementCount must be a non-negative integer.');
    }
    validated.parsedStatementCount = result.parsedStatementCount;
  }
  return validated;
}

// The built-in stub detector (the default, and the reference
// implementation of the contract): it normalizes its input and
// nothing else. A batch record `{ tool, results: [...] }`
// normalizes each result with the batch tool forced as
// discovery_tool; any other object is treated as a single raw
// record. A non-object input throws DETECTOR_INVALID_INPUT. Bad
// records are counted in `skipped`, never thrown.
function stubDetector(input, defaults) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('DETECTOR_INVALID_INPUT: detector input must be an object (a raw record or a { tool, results } batch).');
  }
  if (Array.isArray(input.results)) {
    if (input.tool !== undefined && input.tool !== null && !isNonEmptyString(input.tool)) {
      throw new Error('DETECTOR_INVALID_INPUT: batch tool must be a non-empty string when present.');
    }
    return runDetectorOnRecords(input.results, input.tool, defaults);
  }
  return runDetectorOnRecords([input], undefined, defaults);
}

// Run a detector against an input record and normalize its result.
// The detector receives a defensive copy of the input (JSON
// round-trip for JSON-shaped input; a shallow copy if that fails),
// so a buggy or hostile detector cannot mutate the caller's
// record. A detector that throws, or returns an invalid result,
// is caught: the returned envelope is `findings: []`, `skipped:
// 0`, the failure in `errors`, and the `error` field set — the
// caller never crashes because of a detector.
function runDetector(detector, input, defaults) {
  if (typeof detector !== 'function') {
    throw new Error('DETECTOR_INVALID_DETECTOR: detector must be a function.');
  }
  let copy;
  try {
    copy = JSON.parse(JSON.stringify(input));
  } catch {
    copy = { ...(input && typeof input === 'object' ? input : {}) };
  }
  try {
    return validateDetectorResult(detector(copy, defaults));
  } catch (error) {
    return {
      findings: [],
      skipped: 0,
      errors: [`detector error: ${error.message}`],
      error: error.message,
    };
  }
}

// Resolve a detector specification to { detector, source }:
//   - undefined / null -> null (no detector configured).
//   - 'stub' -> the built-in stub detector, source 'stub'.
//   - 'secret-scan' -> the first real detector (round 86),
//     source 'secret-scan'.
//   - 'dangerous-call' -> the second real detector (round 87),
//     source 'dangerous-call'.
//   - 'insecure-crypto' -> the third real detector (round 88),
//     source 'insecure-crypto'.
//   - 'hardcoded-credential' -> the fourth real detector (round 89),
//     source 'hardcoded-credential'.
//   - 'insecure-transport' -> the fifth real detector (round 90),
//     source 'insecure-transport'.
//   - 'tainted-deserialize' -> the sixth real detector (round 95),
//     the first parser-based one, source 'tainted-deserialize'.
//   - 'tainted-command-execution' -> the seventh real detector
//     (round 100), the second parser-based one, source
//     'tainted-command-execution'.
//   - 'tainted-sql' -> the eighth real detector (round 103),
//     the third parser-based one, source 'tainted-sql'.
//   - 'tainted-xss' -> the ninth real detector (round 104),
//     the fourth parser-based one, source 'tainted-xss'.
//   - 'tainted-ssti' -> the tenth real detector (round 105),
//     the fifth parser-based one, source 'tainted-ssti'.
//   - 'tainted-path-traversal' -> the eleventh real detector
//     (round 105), the sixth parser-based one, source
//     'tainted-path-traversal'.
//   - 'tainted-ssrf' -> the twelfth real detector (round 105),
//     the seventh parser-based one, source 'tainted-ssrf'.
//   - 'tainted-ldap' -> the thirteenth real detector (round 107),
//     the eighth parser-based one, source 'tainted-ldap'.
//   - 'tainted-xpath' -> the fourteenth real detector (round 107),
//     the ninth parser-based one, source 'tainted-xpath'.
//   - 'tainted-open-redirect' -> the fifteenth real detector
//     (round 107), the tenth parser-based one, source
//     'tainted-open-redirect'.
//   - 'solidity-reentrancy' -> the sixteenth real detector
//     (round 108), the first SOLIDITY detector — it does NOT
//     reuse the JavaScript taint engine (which is
//     JavaScript-specific); it runs a separate analysis
//     over the Solidity subset AST (sol-parser.js),
//     source 'solidity-reentrancy'.
//   - 'solidity-access-control' -> the seventeenth real
//     detector (round 109), the second SOLIDITY detector —
//     it runs a separate analysis over the Solidity subset
//     AST, flagging an external/public function that
//     performs a sensitive operation (state write,
//     fund-moving call, selfdestruct, delegatecall) with
//     no access control (CWE-862), source
//     'solidity-access-control'.
//   - 'solidity-unprotected-initializer' -> the eighteenth
//     real detector (round 109), the third SOLIDITY
//     detector — it runs a separate analysis over the
//     Solidity subset AST, flagging an external/public
//     initialize() with neither the `initializer` /
//     `reinitializer` modifier nor any access control
//     (CWE-862), source 'solidity-unprotected-initializer'.
//   - 'solidity-rounding' -> the nineteenth real detector
//     (round 110), the fourth SOLIDITY detector — it runs
//     a separate analysis over the Solidity subset AST,
//     flagging a `*` whose operand is directly a `/`
//     (division before multiplication, CWE-682), source
//     'solidity-rounding'.
//   - 'solidity-tx-origin' -> the twentieth real detector
//     (round 110), the fifth SOLIDITY detector — it runs
//     a separate analysis over the Solidity subset AST,
//     flagging a `==` / `!=` comparison containing
//     `tx.origin` in a function or modifier body (CWE-862),
//     source 'solidity-tx-origin'.
//   - 'solidity-weak-randomness' -> the twenty-first real
//     detector (round 110), the sixth SOLIDITY detector —
//     it runs a separate analysis over the Solidity subset
//     AST, flagging block entropy (block.timestamp /
//     block.number / blockhash / block.difficulty /
//     block.prevrandao / block.coinbase) inside a hash
//     call, a modulo, or a seed initializer (CWE-338),
//     source 'solidity-weak-randomness'.
//   - 'solidity-oracle-dependence' -> the twenty-second
//     real detector (round 111), the seventh SOLIDITY
//     detector — it runs a separate analysis over the
//     Solidity subset AST, flagging a single-source price
//     (`getReserves`, `getAmountsOut` / `getAmountsIn`,
//     `latestAnswer` / `latestRoundData`) used in
//     arithmetic with no TWAP, median, or staleness
//     check in the same function (CWE-829), source
//     'solidity-oracle-dependence'.
//   - 'solidity-signature-replay' -> the twenty-third
//     real detector (round 111), the eighth SOLIDITY
//     detector — it runs a separate analysis over the
//     Solidity subset AST, flagging a compared
//     `ecrecover` authorization whose signed message
//     carries no nonce, no deadline, and no EIP-712
//     domain separator (CWE-294), source
//     'solidity-signature-replay'.
//   - 'solidity-unchecked-call' -> the twenty-fourth
//     real detector (round 112), the ninth SOLIDITY
//     detector — it runs a separate analysis over the
//     Solidity subset AST, flagging a low-level call
//     (`.call` / `.delegatecall` / `.staticcall` /
//     `.send`) whose return value is never checked in
//     the same function or modifier body (CWE-252),
//     source 'solidity-unchecked-call'.
//   - 'solidity-cross-function-reentrancy' -> the
//     twenty-fifth real detector (round 112), the tenth
//     SOLIDITY detector — it runs a separate analysis
//     over the Solidity subset AST, flagging a function
//     that performs an external call and then reads a
//     state variable while a different external/public
//     function of the same contract writes it (CWE-841),
//     source 'solidity-cross-function-reentrancy'.
//   - 'tainted-xxe' -> the twenty-sixth real detector
//     (round 113), the eleventh parser-based one, source
//     'tainted-xxe'.
//   - 'tainted-redos' -> the twenty-seventh real detector
//     (round 113), the twelfth parser-based one, source
//     'tainted-redos'.
//   - 'tainted-prototype-pollution' -> the twenty-eighth
//     real detector (round 114), the thirteenth
//     parser-based one, source
//     'tainted-prototype-pollution'.
//   - 'all-js' -> the shared-parse multi-detector (round
//     120), NOT a thirty-third detector: it runs the 13
//     JavaScript parser-based detectors over ONE parse of
//     each record and returns their findings concatenated
//     in the canonical config order, source 'all-js'.
//     The regex detectors and the Solidity/Python/PHP
//     detectors are NOT part of it.
//   - 'tainted-pickle' -> the twenty-ninth real detector
//     (round 115), the FIRST PYTHON detector — it runs a
//     separate taint analysis over the Python subset AST
//     (py-parser.js), NOT the JavaScript taint engine,
//     flagging tainted data reaching pickle / marshal /
//     yaml.load / shelve deserialization sinks (CWE-502),
//     source 'tainted-pickle'.
//   - 'tainted-include' -> the thirtieth real detector
//     (round 116), the FIRST PHP detector — it runs a
//     separate taint analysis over the PHP subset AST
//     (php-parser.js), NOT the JavaScript taint engine,
//     flagging tainted data reaching include / require /
//     include_once / require_once (CWE-98), source
//     'tainted-include'.
//   - 'tainted-unserialize' -> the thirty-first real
//     detector (round 116), the SECOND PHP detector —
//     it runs a separate taint analysis over the PHP
//     subset AST (php-parser.js), NOT the JavaScript
//     taint engine, flagging tainted data reaching
//     unserialize() (CWE-502), source
//     'tainted-unserialize'.
//   - 'tainted-py-command-execution' -> the thirty-second
//     real detector (round 130), the SECOND PYTHON
//     detector — it runs a separate taint analysis over
//     the Python subset AST (py-parser.js), NOT the
//     JavaScript taint engine, sharing the config-driven
//     analyzer extracted from tainted-pickle into
//     py-taint.js in this round, flagging tainted data
//     reaching command-execution sinks (CWE-78), source
//     'tainted-py-command-execution'.
//   - 'tainted-py-eval-exec' -> the thirty-third real
//     detector (round 132), the THIRD PYTHON detector —
//     it runs a separate taint analysis over the Python
//     subset AST (py-parser.js), NOT the JavaScript taint
//     engine, sharing the same config-driven analyzer in
//     py-taint.js, flagging tainted data reaching
//     code-execution sinks (CWE-94), source
//     'tainted-py-eval-exec'.
//   - 'tainted-php-command-execution' -> the
//     thirty-fourth real detector (round 133), the THIRD
//     PHP detector — it runs a separate taint analysis
//     over the PHP subset AST (php-parser.js), NOT the
//     JavaScript taint engine, sharing the same
//     config-driven analyzer in php-taint.js, flagging
//     tainted data reaching command-execution sinks
//     (CWE-78), source 'tainted-php-command-execution'.
//   - 'tainted-php-file-upload' -> the thirty-fifth
//     real detector (round 135), the FOURTH PHP
//     detector — it runs a separate taint analysis over
//     the PHP subset AST (php-parser.js), NOT the
//     JavaScript taint engine, sharing the same
//     config-driven analyzer in php-taint.js, flagging
//     tainted data reaching `move_uploaded_file`
//     (CWE-434), source 'tainted-php-file-upload'.
//   - 'tainted-php-sql-injection' -> the thirty-sixth
//     real detector (round 135), the FIFTH PHP
//     detector — it runs a separate taint analysis over
//     the PHP subset AST (php-parser.js), NOT the
//     JavaScript taint engine, sharing the same
//     config-driven analyzer in php-taint.js, flagging
//     tainted data reaching SQL query sinks (CWE-89),
//     source 'tainted-php-sql-injection'.
//   - 'tainted-py-ssrf' -> the thirty-seventh real
//     detector (round 137), the FOURTH PYTHON detector
//     — it runs a separate taint analysis over the
//     Python subset AST (py-parser.js), NOT the
//     JavaScript taint engine, sharing the same
//     config-driven analyzer in py-taint.js, flagging
//     tainted data reaching SSRF sinks (CWE-918),
//     source 'tainted-py-ssrf'.
//   - 'tainted-php-path-traversal' -> the thirty-eighth
//     real detector (round 137), the SIXTH PHP
//     detector — it runs a separate taint analysis over
//     the PHP subset AST (php-parser.js), NOT the
//     JavaScript taint engine, sharing the same
//     config-driven analyzer in php-taint.js, flagging
//     tainted data reaching filesystem path sinks
//     (CWE-22), source 'tainted-php-path-traversal'.
//   - 'solidity-unchecked-erc20-transfer' -> the
//     thirty-ninth real detector (round 139), the
//     ELEVENTH SOLIDITY detector — it runs a separate
//     analysis over the Solidity subset AST
//     (sol-parser.js), NOT the JavaScript taint engine,
//     flagging an ERC20 `transfer` / `transferFrom`
//     call whose return value is never checked in the
//     same function or modifier body (CWE-252), source
//     'solidity-unchecked-erc20-transfer'.
//   - 'tainted-py-xpath' -> the fortieth real detector
//     (round 139), the FIFTH PYTHON detector — it runs
//     a separate taint analysis over the Python subset
//     AST (py-parser.js), NOT the JavaScript taint
//     engine, sharing the same config-driven analyzer
//     in py-taint.js, flagging tainted data reaching
//     XPath evaluation sinks (CWE-643), source
//     'tainted-py-xpath'.
//   - 'tainted-py-ldap' -> the forty-sixth real detector
//     (round 144), the SIXTH PYTHON detector — it runs
//     a separate taint analysis over the Python subset
//     AST (py-parser.js), NOT the JavaScript taint
//     engine, sharing the same config-driven analyzer
//     in py-taint.js (extended this round with minimal
//     method resolution: connection-constructor
//     bindings), flagging tainted data reaching LDAP
//     search sinks on a connection object
//     (`ldap3.Connection.search`, python-ldap `search` /
//     `search_s` / `search_st` / `search_ext` /
//     `search_ext_s`) (CWE-90), source 'tainted-py-ldap'.
//   - 'rust-unwrap-expect' -> the forty-first real detector
//     (round 143), the FIRST RUST detector — a regex scan
//     over operator-supplied text (no parser, no toolchain),
//     flagging `.unwrap()` / `.expect(` calls (CWE-754),
//     source 'rust-unwrap-expect'.
//   - 'rust-unsafe-block' -> the forty-second real detector
//     (round 143), the SECOND RUST detector — a regex scan
//     over operator-supplied text, flagging `unsafe` blocks
//     and `unsafe fn` / `extern` / `impl` / `trait`
//     declarations (CWE-693), source 'rust-unsafe-block'.
//   - 'rust-transmute' -> the forty-third real detector
//     (round 143), the THIRD RUST detector — a regex scan
//     over operator-supplied text, flagging `transmute` /
//     `transmute_copy` calls, with an optional single-level
//     turbofish (CWE-704), source 'rust-transmute'.
//   - 'rust-static-mut' -> the forty-fourth real detector
//     (round 143), the FOURTH RUST detector — a regex scan
//     over operator-supplied text, flagging `static mut`
//     declarations (CWE-362), source 'rust-static-mut'.
//   - 'rust-unchecked-arithmetic' -> the forty-fifth real
//     detector (round 143), the FIFTH RUST detector — a
//     regex scan over operator-supplied text, flagging
//     arithmetic inside brackets (`vec![0; n + 1]`) and
//     inside allocation calls (`with_capacity` / `reserve`
//     / `resize` / `repeat`) (CWE-190), source
//     'rust-unchecked-arithmetic'.
//   - 'ts-attestor-balance-delta' -> the forty-seventh
//     real detector (round 165), the FIRST TYPESCRIPT
//     detector — a regex scan over operator-supplied text
//     (no JS parse path: TypeScript rejects the Acorn
//     parser), flagging a function that collects order-id
//     tokens into an orderId-named collection, only warns
//     when more than one is present, and then returns the
//     recipient's full balance delta with no split and no
//     rejection (CWE-841), source
//     'ts-attestor-balance-delta'.
//   - 'solidity-digest-scope' -> the forty-eighth real
//     detector (round 171), the TWELFTH SOLIDITY
//     detector — it runs a separate analysis over the
//     Solidity subset AST (sol-parser.js), NOT the
//     JavaScript taint engine, flagging a signed entry
//     parameter that moves value but is not bound by
//     the signature digest that authorizes the entry
//     (CWE-347), source 'solidity-digest-scope'.
//   - 'solidity-fee-cap' -> the forty-ninth real
//     detector (round 172), the THIRTEENTH SOLIDITY
//     detector — it runs a separate analysis over the
//     Solidity subset AST (sol-parser.js), NOT the
//     JavaScript taint engine, flagging a fee field
//     copied without an upper bound into a payload
//     that a signed entry returns for signing
//     (CWE-770), source 'solidity-fee-cap'.
//   - 'solidity-arbitrary-call' -> the fiftieth real
//     detector (round 182), the FOURTEENTH SOLIDITY
//     detector — it runs a separate analysis over the
//     Solidity subset AST (sol-parser.js), NOT the
//     JavaScript taint engine, flagging an external
//     call in an unguarded entry function whose
//     target and calldata are both caller-chosen
//     (CWE-470), source 'solidity-arbitrary-call'.
//   - 'solidity-spot-price' -> the fifty-first real
//     detector (round 182), the FIFTEENTH SOLIDITY
//     detector — it runs a separate analysis over the
//     Solidity subset AST (sol-parser.js), NOT the
//     JavaScript taint engine, flagging a price
//     computed as a ratio of the contract's own
//     token balances for different tokens
//     (CWE-829), source 'solidity-spot-price'.
//   - 'solidity-strict-balance-equality' -> the
//     fifty-second real detector (round 182), the
//     SIXTEENTH SOLIDITY detector — it runs a
//     separate analysis over the Solidity subset AST
//     (sol-parser.js), NOT the JavaScript taint
//     engine, flagging a revert guard that demands
//     strict equality between the share supply and
//     the contract's token balance (CWE-754), source
//     'solidity-strict-balance-equality'.
//   - 'solidity-push-payment-dos' -> the fifty-third
//     real detector (round 182), the SEVENTEENTH
//     SOLIDITY detector — it runs a separate
//     analysis over the Solidity subset AST
//     (sol-parser.js), NOT the JavaScript taint
//     engine, flagging a `.transfer(...)` in a
//     payable function to a stored address any
//     caller can become (CWE-400), source
//     'solidity-push-payment-dos'.
//   - 'solidity-vote-gated-action' -> the fifty-fourth
//     real detector (round 183), the EIGHTEENTH
//     SOLIDITY detector — it runs a separate analysis over the
//     Solidity subset AST (sol-parser.js), NOT the
//     JavaScript taint engine, flagging an entry function
//     that schedules an arbitrary external call behind a
//     governance-votes gate (CWE-284), source
//     'solidity-vote-gated-action'.
//   - 'solidity-missing-code-check' -> the fifty-fifth
//     real detector (round 205), the NINETEENTH
//     SOLIDITY detector — it runs a separate analysis over the
//     Solidity subset AST (sol-parser.js), NOT the
//     JavaScript taint engine, flagging a callback/
//     consumer address stored without a code check
//     where fulfillment reverts for an address with
//     no code (CWE-754), source
//     'solidity-missing-code-check'.
//   - 'solidity-oracle-zero-answer' -> the fifty-sixth
//     real detector (round 206), the TWENTIETH
//     SOLIDITY detector — it runs a separate analysis over the
//     Solidity subset AST (sol-parser.js), NOT the
//     JavaScript taint engine, flagging a Chainlink
//     feed answer that reaches a divisor with no
//     dominating zero-excluding check (CWE-369), source
//     'solidity-oracle-zero-answer'.
//   - 'solidity-oracle-staleness-underflow' -> the
//     fifty-seventh real detector (round 207), the
//     TWENTY-FIRST SOLIDITY detector — it runs a
//     separate analysis over the Solidity subset AST
//     (sol-parser.js), NOT the JavaScript taint
//     engine, flagging a Chainlink feed updatedAt
//     subtracted from block.timestamp with no
//     dominating not-in-the-future check (CWE-191),
//     source 'solidity-oracle-staleness-underflow'.
//   - 'solidity-flash-loan-balance-repayment' -> the
//     fifty-eighth real detector (round 209), the
//     TWENTY-SECOND SOLIDITY detector — it runs a
//     separate analysis over the Solidity subset AST
//     (sol-parser.js), NOT the JavaScript taint
//     engine, flagging a native-ETH flash loan whose
//     repayment is verified only by the raw contract
//     balance in a contract whose deposit credits a
//     claimable internal balance (CWE-841), source
//     'solidity-flash-loan-balance-repayment'.
//   - 'solidity-noop-verifier' -> the fifty-ninth real
//     detector (round 240), the TWENTY-THIRD SOLIDITY
//     detector — it runs a separate analysis over the
//     Solidity subset AST (sol-parser.js), NOT the
//     JavaScript taint engine, flagging a verify /
//     validate / check function whose success is
//     reachable with no effective check of its evidence
//     parameter (empty body, constant true, discarded
//     result; CWE-347), source 'solidity-noop-verifier'.
//   - 'solidity-arbitrary-delegatecall' -> the sixtieth
//     real detector (round 241), the TWENTY-FOURTH
//     SOLIDITY detector — it runs a separate analysis
//     over the Solidity subset AST (sol-parser.js), NOT
//     the JavaScript taint engine, flagging an unguarded
//     delegatecall whose target and/or calldata is
//     caller-controlled (CWE-829), source
//     'solidity-arbitrary-delegatecall'.
//   - 'solidity-parallel-array-length' -> the
//     sixty-first real detector (round 242), the
//     TWENTY-FIFTH SOLIDITY detector — it runs a
//     separate analysis over the Solidity subset AST
//     (sol-parser.js), NOT the JavaScript taint
//     engine, flagging parallel arrays indexed by one
//     loop variable with no dominating length proof
//     (CWE-20), source
//     'solidity-parallel-array-length'.
//   - 'ts-async-response-slot-race' -> the
//     sixty-second real detector (round 320), the
//     SECOND TYPESCRIPT detector — a regex scan over
//     operator-supplied text (no JS parse path:
//     TypeScript rejects the Acorn parser), flagging a
//     single-slot promise bridge that rejects the
//     previous request and overwrites the slot before
//     the new request is displayed, then resolves
//     whatever promise currently sits in the slot on
//     approval with no request-id check (CWE-362),
//     source 'ts-async-response-slot-race'.
//   - 'go-unsafe-patterns' -> the sixty-third real
//     detector (round 364), the FIRST GO detector — a
//     regex + intra-file taint scan over operator-supplied
//     Go text (no Go parser/toolchain), flagging SQL
//     format/concat, dynamic/shell command exec, tainted
//     path traversal and SSRF, template.HTML XSS,
//     InsecureSkipVerify, and math/rand security values
//     (CWE-89/78/22/918/79/295/338), source
//     'go-unsafe-patterns'.
//   - 'go-race-patterns' -> the sixty-fourth real
//     detector (round 365), the SECOND GO detector — a
//     regex + brace-span scan over operator-supplied Go
//     text (no Go parser/toolchain), flagging single
//     pending-response slot overwrite (Keeper TON Connect
//     analogue), unsynchronized shared map/counter writes
//     from goroutine literals, loop-variable capture,
//     double channel close, and WaitGroup Add-in-goroutine
//     / Wait-before-Add (CWE-362/366), source
//     'go-race-patterns'.
//   - 'mobile-unsafe-patterns' -> the sixty-fifth real
//     detector (round 366), the FIRST MOBILE detector — a
//     regex scan over operator-supplied Kotlin/Java Android,
//     Swift iOS, and manifest/plist text (no mobile
//     toolchain/parser), flagging hardcoded secrets,
//     plaintext token storage, exported components without
//     permission, WebView JS bridge/file access, cleartext
//     traffic, TLS trust-all, weak crypto, biometric prompt
//     without CryptoObject, unvalidated deep links, and
//     sensitive logging (CWE-798/922/926/749/319/295/327/
//     287/939/532), source 'mobile-unsafe-patterns'.
//   - 'api-unsafe-patterns' -> the sixty-sixth real
//     detector (round 367), the FIRST API detector — a
//     regex scan over operator-supplied Node/Express and
//     Python FastAPI/Flask text (no framework runtime),
//     flagging IDOR without ownership check, missing auth
//     on sensitive routes, mass assignment, weak JWT,
//     CORS wildcard+credentials, missing rate limit on
//     login/OTP, SSRF, SQL/NoSQL injection, uncapped
//     pagination, error-stack leak, unsigned webhooks, and
//     missing tenant filter (CWE-639/862/915/347/942/307/
//     918/89/770/209/345/863), source 'api-unsafe-patterns'.
//   - 'npm-unsafe-patterns' -> the sixty-seventh real
//     detector (round 368), the FIRST npm/package detector —
//     a regex scan over operator-supplied Node source and
//     package.json manifest text (no install, no registry),
//     flagging prototype-pollution merge, nested-quantifier
//     ReDoS, zip-slip entry writes, shell command injection,
//     SSRF, unsafe deserialization, dangerous install
//     scripts, typosquat/dependency-confusion name signals,
//     files-field leaks, exports wildcard bypass, vm/eval
//     escape, and timing-unsafe secret comparison
//     (CWE-1321/1333/22/78/918/502/506/1357/200/862/95/208),
//     source 'npm-unsafe-patterns'.
//   - a function -> the function itself, source 'inline'.
//   - a string path -> loadDetector(path, skillRoot).
// Anything else throws DETECTOR_INVALID_DETECTOR.
function getDetector(spec, skillRoot) {
  if (spec === undefined || spec === null) return null;
  if (spec === 'stub') return { detector: stubDetector, source: 'stub' };
  if (spec === 'secret-scan') return { detector: secretScanDetector, source: 'secret-scan' };
  if (spec === 'dangerous-call') return { detector: dangerousCallDetector, source: 'dangerous-call' };
  if (spec === 'insecure-crypto') return { detector: insecureCryptoDetector, source: 'insecure-crypto' };
  if (spec === 'hardcoded-credential') return { detector: hardcodedCredentialDetector, source: 'hardcoded-credential' };
  if (spec === 'insecure-transport') return { detector: insecureTransportDetector, source: 'insecure-transport' };
  if (spec === 'tainted-deserialize') return { detector: taintedDeserializeDetector, source: 'tainted-deserialize' };
  if (spec === 'tainted-command-execution') return { detector: taintedCommandExecutionDetector, source: 'tainted-command-execution' };
  if (spec === 'tainted-sql') return { detector: taintedSqlDetector, source: 'tainted-sql' };
  if (spec === 'tainted-xss') return { detector: taintedXssDetector, source: 'tainted-xss' };
  if (spec === 'tainted-ssti') return { detector: taintedSstiDetector, source: 'tainted-ssti' };
  if (spec === 'tainted-path-traversal') return { detector: taintedPathTraversalDetector, source: 'tainted-path-traversal' };
  if (spec === 'tainted-ssrf') return { detector: taintedSsrfDetector, source: 'tainted-ssrf' };
  if (spec === 'tainted-ldap') return { detector: taintedLdapDetector, source: 'tainted-ldap' };
  if (spec === 'tainted-xpath') return { detector: taintedXpathDetector, source: 'tainted-xpath' };
  if (spec === 'tainted-open-redirect') return { detector: taintedOpenRedirectDetector, source: 'tainted-open-redirect' };
  if (spec === 'tainted-xxe') return { detector: taintedXxeDetector, source: 'tainted-xxe' };
  if (spec === 'tainted-redos') return { detector: taintedRedosDetector, source: 'tainted-redos' };
  if (spec === 'tainted-prototype-pollution') return { detector: taintedPrototypePollutionDetector, source: 'tainted-prototype-pollution' };
  if (spec === 'all-js') return { detector: allJsDetector, source: 'all-js' };
  if (spec === 'tainted-pickle') return { detector: taintedPickleDetector, source: 'tainted-pickle' };
  if (spec === 'tainted-include') return { detector: taintedIncludeDetector, source: 'tainted-include' };
  if (spec === 'tainted-unserialize') return { detector: taintedUnserializeDetector, source: 'tainted-unserialize' };
  if (spec === 'tainted-py-command-execution') return { detector: taintedPyCommandExecutionDetector, source: 'tainted-py-command-execution' };
  if (spec === 'tainted-py-eval-exec') return { detector: taintedPyEvalExecDetector, source: 'tainted-py-eval-exec' };
  if (spec === 'tainted-py-ssrf') return { detector: taintedPySsrfDetector, source: 'tainted-py-ssrf' };
  if (spec === 'tainted-py-xpath') return { detector: taintedPyXpathDetector, source: 'tainted-py-xpath' };
  if (spec === 'tainted-py-ldap') return { detector: taintedPyLdapDetector, source: 'tainted-py-ldap' };
  if (spec === 'rust-unwrap-expect') return { detector: rustUnwrapExpectDetector, source: 'rust-unwrap-expect' };
  if (spec === 'rust-unsafe-block') return { detector: rustUnsafeBlockDetector, source: 'rust-unsafe-block' };
  if (spec === 'rust-transmute') return { detector: rustTransmuteDetector, source: 'rust-transmute' };
  if (spec === 'rust-static-mut') return { detector: rustStaticMutDetector, source: 'rust-static-mut' };
  if (spec === 'rust-unchecked-arithmetic') return { detector: rustUncheckedArithmeticDetector, source: 'rust-unchecked-arithmetic' };
  if (spec === 'ts-attestor-balance-delta') return { detector: tsAttestorBalanceDeltaDetector, source: 'ts-attestor-balance-delta' };
  if (spec === 'tainted-php-command-execution') return { detector: taintedPhpCommandExecutionDetector, source: 'tainted-php-command-execution' };
  if (spec === 'tainted-php-file-upload') return { detector: taintedPhpFileUploadDetector, source: 'tainted-php-file-upload' };
  if (spec === 'tainted-php-sql-injection') return { detector: taintedPhpSqlInjectionDetector, source: 'tainted-php-sql-injection' };
  if (spec === 'tainted-php-path-traversal') return { detector: taintedPhpPathTraversalDetector, source: 'tainted-php-path-traversal' };
  if (spec === 'solidity-reentrancy') return { detector: solidityReentrancyDetector, source: 'solidity-reentrancy' };
  if (spec === 'solidity-access-control') return { detector: solidityAccessControlDetector, source: 'solidity-access-control' };
  if (spec === 'solidity-unprotected-initializer') return { detector: solidityUnprotectedInitializerDetector, source: 'solidity-unprotected-initializer' };
  if (spec === 'solidity-rounding') return { detector: solidityRoundingDetector, source: 'solidity-rounding' };
  if (spec === 'solidity-tx-origin') return { detector: solidityTxOriginDetector, source: 'solidity-tx-origin' };
  if (spec === 'solidity-weak-randomness') return { detector: solidityWeakRandomnessDetector, source: 'solidity-weak-randomness' };
  if (spec === 'solidity-oracle-dependence') return { detector: solidityOracleDependenceDetector, source: 'solidity-oracle-dependence' };
  if (spec === 'solidity-signature-replay') return { detector: soliditySignatureReplayDetector, source: 'solidity-signature-replay' };
  if (spec === 'solidity-unchecked-call') return { detector: solidityUncheckedCallDetector, source: 'solidity-unchecked-call' };
  if (spec === 'solidity-cross-function-reentrancy') return { detector: solidityCrossFunctionReentrancyDetector, source: 'solidity-cross-function-reentrancy' };
  if (spec === 'solidity-unchecked-erc20-transfer') return { detector: solidityUncheckedErc20TransferDetector, source: 'solidity-unchecked-erc20-transfer' };
  if (spec === 'solidity-digest-scope') return { detector: solidityDigestScopeDetector, source: 'solidity-digest-scope' };
  if (spec === 'solidity-fee-cap') return { detector: solidityFeeCapDetector, source: 'solidity-fee-cap' };
  if (spec === 'solidity-arbitrary-call') return { detector: solidityArbitraryCallDetector, source: 'solidity-arbitrary-call' };
  if (spec === 'solidity-spot-price') return { detector: soliditySpotPriceDetector, source: 'solidity-spot-price' };
  if (spec === 'solidity-strict-balance-equality') return { detector: solidityStrictBalanceEqualityDetector, source: 'solidity-strict-balance-equality' };
  if (spec === 'solidity-push-payment-dos') return { detector: solidityPushPaymentDosDetector, source: 'solidity-push-payment-dos' };
  if (spec === 'solidity-vote-gated-action') return { detector: solidityVoteGatedActionDetector, source: 'solidity-vote-gated-action' };
  if (spec === 'solidity-missing-code-check') return { detector: solidityMissingCodeCheckDetector, source: 'solidity-missing-code-check' };
  if (spec === 'solidity-oracle-zero-answer') return { detector: solidityOracleZeroAnswerDetector, source: 'solidity-oracle-zero-answer' };
  if (spec === 'solidity-oracle-staleness-underflow') return { detector: solidityOracleStalenessUnderflowDetector, source: 'solidity-oracle-staleness-underflow' };
  if (spec === 'solidity-flash-loan-balance-repayment') return { detector: solidityFlashLoanBalanceRepaymentDetector, source: 'solidity-flash-loan-balance-repayment' };
  if (spec === 'solidity-noop-verifier') return { detector: solidityNoopVerifierDetector, source: 'solidity-noop-verifier' };
  if (spec === 'solidity-arbitrary-delegatecall') return { detector: solidityArbitraryDelegatecallDetector, source: 'solidity-arbitrary-delegatecall' };
  if (spec === 'solidity-parallel-array-length') return { detector: solidityParallelArrayLengthDetector, source: 'solidity-parallel-array-length' };
  if (spec === 'ts-async-response-slot-race') return { detector: tsAsyncResponseSlotRaceDetector, source: 'ts-async-response-slot-race' };
  if (spec === 'go-unsafe-patterns') return { detector: goUnsafePatternsDetector, source: 'go-unsafe-patterns' };
  if (spec === 'go-race-patterns') return { detector: goRacePatternsDetector, source: 'go-race-patterns' };
  if (spec === 'mobile-unsafe-patterns') return { detector: mobileUnsafePatternsDetector, source: 'mobile-unsafe-patterns' };
  if (spec === 'api-unsafe-patterns') return { detector: apiUnsafePatternsDetector, source: 'api-unsafe-patterns' };
  if (spec === 'npm-unsafe-patterns') return { detector: npmUnsafePatternsDetector, source: 'npm-unsafe-patterns' };
  if (typeof spec === 'function') return { detector: spec, source: 'inline' };
  if (typeof spec === 'string') return loadDetector(spec, skillRoot);
  throw new Error('DETECTOR_INVALID_DETECTOR: detector must be "stub", a function, or a module path string.');
}

// Load a detector module from inside the skill directory.
// Returns { detector, source } where source is the file basename
// (or the module's `name` property when it is a non-empty string).
// Refusals, all named:
//   DETECTOR_NOT_FOUND — the path does not exist.
//   DETECTOR_NOT_A_FILE — the path exists but is not a file.
//   DETECTOR_SYMLINK_REFUSED — the file itself is a symlink, or
//     its realpath escapes the real skill root.
//   DETECTOR_PATH_OUTSIDE_SKILL — an absolute path outside the
//     skill root (relative paths are resolved under the root).
//   DETECTOR_LOAD_FAILED — require() failed.
//   DETECTOR_INVALID_MODULE — the export is not a function and
//     has no `detect` function.
function loadDetector(modulePath, skillRoot) {
  const root = skillRoot || DEFAULT_SKILL_ROOT;
  const resolved = path.isAbsolute(modulePath)
    ? path.resolve(modulePath)
    : path.resolve(root, modulePath);
  if (resolved !== root && !resolved.startsWith(`${root}${path.sep}`)) {
    throw new Error(`DETECTOR_PATH_OUTSIDE_SKILL: detector path ${modulePath} resolves outside the skill directory.`);
  }
  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch {
    throw new Error(`DETECTOR_NOT_FOUND: detector module not found: ${modulePath}.`);
  }
  if (stat.isSymbolicLink()) {
    throw new Error(`DETECTOR_SYMLINK_REFUSED: detector path ${modulePath} is a symlink; load the real file instead.`);
  }
  if (!stat.isFile()) {
    throw new Error(`DETECTOR_NOT_A_FILE: detector path ${modulePath} is not a file.`);
  }
  let realRoot;
  let realPath;
  try {
    realRoot = fs.realpathSync(root);
    realPath = fs.realpathSync(resolved);
  } catch (error) {
    throw new Error(`DETECTOR_LOAD_FAILED: cannot resolve detector path ${modulePath}: ${error.message}`);
  }
  if (realPath !== realRoot && !realPath.startsWith(`${realRoot}${path.sep}`)) {
    throw new Error(`DETECTOR_SYMLINK_REFUSED: detector path ${modulePath} resolves outside the skill directory.`);
  }
  let exported;
  try {
    exported = require(resolved);
  } catch (error) {
    throw new Error(`DETECTOR_LOAD_FAILED: cannot load detector module ${modulePath}: ${error.message}`);
  }
  let detector = null;
  if (typeof exported === 'function') {
    detector = exported;
  } else if (exported && typeof exported === 'object' && typeof exported.detect === 'function') {
    detector = exported.detect;
  }
  if (!detector) {
    throw new Error(`DETECTOR_INVALID_MODULE: detector module ${modulePath} must export a function (or an object with a detect function).`);
  }
  let source = path.basename(resolved);
  if (exported && typeof exported === 'object' && typeof exported.name === 'string' && exported.name.trim() !== '') {
    source = exported.name.trim();
  }
  return { detector, source };
}

module.exports = {
  DEFAULT_SKILL_ROOT,
  runDetectorOnRecords,
  validateDetectorResult,
  stubDetector,
  runDetector,
  getDetector,
  loadDetector,
};
