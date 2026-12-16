// Round 242 — solidity-parallel-array-length detector
// tests.
//
// The detector flags two or more arrays indexed by the
// same loop induction variable with no dominating proof
// that the loop bound stays within every array (the
// Across HubPool executeRootBundle shape, corpus label
// across-b-f4). Exemption is fail-closed only: a
// dominating length-equality / correct-direction
// inequality guard, a min-length bound over the whole
// group, derived arrays of proven equal length, an
// in-loop index guard, or a check helper whose body
// proves the relation. Names, comments, non-dominating
// or wrong-direction or OR-disjunct checks, tautologies,
// partial mins, and empty helpers never exempt — those
// dangerous twins are pinned below.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-parallel-array-length');
const { getDetector } = require('../src/detection/detector');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function run(content) {
  const result = detect({ content, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, result.errors.join('; '));
  return result.findings;
}

const LOOP = 'for (uint256 i = 0; i < a.length; ++i) { g(a[i], b[i]); }';
const HELPER = 'function g(address x, uint256 y) internal {}';
function entry(body, params = 'address[] memory a, uint256[] memory b') {
  return `contract C {
    function f(${params}) external { ${body} }
    ${HELPER}
  }`;
}

test('parallel-array-length: corpus HubPool executeRootBundle is flagged (round 242)', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'corpus', 'across', 'HubPool.sol'), 'utf8');
  const findings = run(source);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'medium');
  assert.equal(findings[0].cwe_id, 'CWE-20');
  assert.equal(findings[0].evidence[0].function, 'executeRootBundle');
  assert.equal(findings[0].evidence[0].helper, '_sendTokensToChainAndUpdatePooledTokenTrackers');
  assert.equal(findings[0].evidence[0].kind, 'single-array-bound');
  assert.match(findings[0].evidence[0].source, /l1Tokens/);
  assert.match(findings[0].evidence[0].source, /netSendAmounts/);
  assert.match(findings[0].evidence[0].source, /bundleLpFees/);
});

test('parallel-array-length: unchecked parallel parameters and state arrays are flagged (round 242)', () => {
  assert.equal(run(entry(LOOP)).length, 1);
  // Count bound with no length proof for either array.
  const counted = run(entry(
    'for (uint256 i = 0; i < n; ++i) { g(a[i], b[i]); }',
    'address[] memory a, uint256[] memory b, uint256 n',
  ));
  assert.equal(counted.length, 1);
  assert.equal(counted[0].evidence[0].kind, 'count-bound');
  // Parallel state arrays.
  assert.equal(run(`contract C {
    address[] tokens; uint256[] amounts;
    function f() external {
      for (uint256 i = 0; i < tokens.length; ++i) { g(tokens[i], amounts[i]); }
    }
    ${HELPER}
  }`).length, 1);
  // Struct-field arrays.
  assert.equal(run(`struct Leaf { address[] tokens; uint256[] amounts; }
  contract C {
    function f(Leaf memory leaf) external {
      for (uint256 i = 0; i < leaf.tokens.length; ++i) { g(leaf.tokens[i], leaf.amounts[i]); }
    }
    ${HELPER}
  }`).length, 1);
  // While loop bounded by one array.
  assert.equal(run(entry(
    'uint256 i = 0; while (i < a.length) { g(a[i], b[i]); ++i; }',
  )).length, 1);
});

test('parallel-array-length: dominating equality and correct-direction checks exempt (round 242)', () => {
  assert.equal(run(entry(`require(a.length == b.length); ${LOOP}`)).length, 0);
  assert.equal(run(entry(`require(b.length == a.length, "mismatch"); ${LOOP}`)).length, 0);
  assert.equal(run(entry(`if (a.length != b.length) revert Mismatch(); ${LOOP}`)).length, 0);
  assert.equal(run(entry(`if (a.length == b.length) { ${LOOP} }`)).length, 0);
  // Length alias in the check and in the bound.
  assert.equal(run(entry(
    'uint256 n = a.length; require(n == b.length);'
    + ' for (uint256 i = 0; i < n; ++i) { g(a[i], b[i]); }',
  )).length, 0);
  // One-direction check that proves the needed direction:
  // the bound array is no longer than the other.
  assert.equal(run(entry(`require(a.length <= b.length); ${LOOP}`)).length, 0);
  assert.equal(run(entry(`require(b.length >= a.length); ${LOOP}`)).length, 0);
  // Equality chain over three arrays.
  assert.equal(run(entry(
    'require(a.length == b.length && b.length == c.length);'
    + ' for (uint256 i = 0; i < a.length; ++i) { h(a[i], b[i], c[i]); }',
    'address[] memory a, uint256[] memory b, uint256[] memory c',
  ).replace(HELPER, 'function h(address x, uint256 y, uint256 z) internal {}')).length, 0);
  // Count bound proven against both arrays.
  assert.equal(run(entry(
    'require(n <= a.length && n <= b.length);'
    + ' for (uint256 i = 0; i < n; ++i) { g(a[i], b[i]); }',
    'address[] memory a, uint256[] memory b, uint256 n',
  )).length, 0);
  // OR of inequalities with revert (the Merkl shape):
  // the continuing path proves both equalities.
  assert.equal(run(entry(
    'uint256 n = a.length;'
    + ' if (n == 0 || n != b.length) revert Mismatch();'
    + ' for (uint256 i = 0; i < n; ++i) { g(a[i], b[i]); }',
  )).length, 0);
  // Enumerable-set values() against its length() count,
  // and a derived array stored in a struct field.
  assert.equal(run(`contract C {
    function f() external {
      uint256 n = _guardians.length();
      address[] memory guardians = _guardians.values();
      uint256[] memory timestamps = new uint256[](n);
      for (uint256 i = 0; i < n; ++i) { g(guardians[i], timestamps[i]); }
    }
    ${HELPER}
  }`).length, 0);
  assert.equal(run(entry(
    'vars.premiums = new uint256[](a.length);'
    + ' for (uint256 i = 0; i < a.length; ++i) { g(a[i], vars.premiums[i]); }',
    'address[] memory a',
  )).length, 0);
  // Check inside the loop before the first use, and an
  // in-loop index guard.
  assert.equal(run(entry(
    'for (uint256 i = 0; i < a.length; ++i) { require(a.length == b.length); g(a[i], b[i]); }',
  )).length, 0);
  assert.equal(run(entry(
    'for (uint256 i = 0; i < a.length; ++i) { if (i >= b.length) break; g(a[i], b[i]); }',
  )).length, 0);
});

test('parallel-array-length: min bound and derived equal-length arrays exempt (round 242)', () => {
  assert.equal(run(entry(
    'uint256 n = a.length < b.length ? a.length : b.length;'
    + ' for (uint256 i = 0; i < n; ++i) { g(a[i], b[i]); }',
  )).length, 0);
  assert.equal(run(entry(
    'for (uint256 i = 0; i < Math.min(a.length, b.length); ++i) { g(a[i], b[i]); }',
  )).length, 0);
  // Derived from the other array's length.
  assert.equal(run(entry(
    'uint256[] memory b = new uint256[](a.length);'
    + ' for (uint256 i = 0; i < a.length; ++i) { g(a[i], b[i]); }',
    'address[] memory a',
  )).length, 0);
  // Both derived from the same length expression.
  assert.equal(run(entry(
    'address[] memory a = new address[](n); uint256[] memory b = new uint256[](n);'
    + ' for (uint256 i = 0; i < a.length; ++i) { g(a[i], b[i]); }',
    'uint256 n',
  )).length, 0);
  // Plain alias is the same array, not a parallel pair.
  assert.equal(run(entry(
    'address[] memory b = a;'
    + ' for (uint256 i = 0; i < a.length; ++i) { g(a[i], b[i]); }',
    'address[] memory a',
  )).length, 0);
});

test('parallel-array-length: caller check exempts a helper, helper check exempts itself (round 242)', () => {
  const withHelper = (entryBody, helperBody) => `contract C {
    function f(address[] memory a, uint256[] memory b) external { ${entryBody} }
    function _process(address[] memory a, uint256[] memory b) internal { ${helperBody} }
    ${HELPER}
  }`;
  const helperLoop = 'for (uint256 i = 0; i < a.length; ++i) { g(a[i], b[i]); }';
  // No check anywhere: flagged at the entry.
  const flagged = run(withHelper('_process(a, b);', helperLoop));
  assert.equal(flagged.length, 1);
  assert.equal(flagged[0].evidence[0].function, 'f');
  assert.equal(flagged[0].evidence[0].helper, '_process');
  // Dominating caller check before the call.
  assert.equal(run(withHelper('require(a.length == b.length); _process(a, b);', helperLoop)).length, 0);
  // The helper checks its own parameters.
  assert.equal(run(withHelper('_process(a, b);', `require(a.length == b.length); ${helperLoop}`)).length, 0);
  // Check helper whose body proves the relation, void
  // and bool forms.
  assert.equal(run(`contract C {
    function f(address[] memory a, uint256[] memory b) external {
      _checkLengths(a, b); ${LOOP}
    }
    function _checkLengths(address[] memory a, uint256[] memory b) internal pure {
      require(a.length == b.length);
    }
    ${HELPER}
  }`).length, 0);
  assert.equal(run(`contract C {
    function f(address[] memory a, uint256[] memory b) external {
      require(_lengthsMatch(a, b)); ${LOOP}
    }
    function _lengthsMatch(address[] memory a, uint256[] memory b) internal pure returns (bool) {
      return a.length == b.length;
    }
    ${HELPER}
  }`).length, 0);
});

test('parallel-array-length: dangerous twins stay flagged (round 242)', () => {
  // Safe name and reassuring comment prove nothing.
  assert.equal(run(`contract C {
    // lengths checked by caller, audited
    function safeBatchChecked(address[] memory a, uint256[] memory b) external { ${LOOP} }
    ${HELPER}
  }`).length, 1);
  // Check after the loop does not dominate the uses.
  assert.equal(run(entry(`${LOOP} require(a.length == b.length);`)).length, 1);
  // Check in a non-containing branch.
  assert.equal(run(entry(
    `if (a.length == b.length) { g(a[0], b[0]); } ${LOOP}`,
  )).length, 1);
  // Wrong-direction one-way check: b may still be shorter.
  assert.equal(run(entry(`require(b.length <= a.length); ${LOOP}`)).length, 1);
  // OR-disjunct check: the length half need not hold.
  assert.equal(run(entry(
    `require(a.length == b.length || msg.sender == owner); ${LOOP}`,
  ).replace('contract C {', 'contract C { address owner;')).length, 1);
  // Tautology and wrong pair.
  assert.equal(run(entry(`require(a.length == a.length); ${LOOP}`)).length, 1);
  assert.equal(run(entry(
    `require(a.length == c.length); ${LOOP}`,
    'address[] memory a, uint256[] memory b, uint256[] memory c',
  )).length, 1);
  // If without exit is not a guard.
  assert.equal(run(entry(
    `if (a.length != b.length) { emit Mismatch(); } ${LOOP}`,
  ).replace('contract C {', 'contract C { event Mismatch();')).length, 1);
  // Reassignment after the check voids it.
  assert.equal(run(entry(
    `require(a.length == b.length); b = other; ${LOOP}`,
    'address[] memory a, uint256[] memory b, uint256[] memory other',
  )).length, 1);
  // Partial min over a three-array group.
  const partialMin = run(entry(
    'uint256 n = a.length < b.length ? a.length : b.length;'
    + ' for (uint256 i = 0; i < n; ++i) { h(a[i], b[i], c[i]); }',
    'address[] memory a, uint256[] memory b, uint256[] memory c',
  ).replace(HELPER, 'function h(address x, uint256 y, uint256 z) internal {}'));
  assert.equal(partialMin.length, 1);
  assert.equal(partialMin[0].evidence[0].kind, 'partial-min-bound');
  // Derived with a different length.
  assert.equal(run(entry(
    'uint256[] memory b = new uint256[](a.length - 1);'
    + ' for (uint256 i = 0; i < a.length; ++i) { g(a[i], b[i]); }',
    'address[] memory a',
  )).length, 1);
});

test('parallel-array-length: helper twins stay flagged (round 242)', () => {
  const withHelper = (entryBody, helperBody) => `contract C {
    function f(address[] memory a, uint256[] memory b) external { ${entryBody} }
    function _process(address[] memory a, uint256[] memory b) internal { ${helperBody} }
    ${HELPER}
  }`;
  const helperLoop = 'for (uint256 i = 0; i < a.length; ++i) { g(a[i], b[i]); }';
  // Caller check after the call.
  assert.equal(run(withHelper('_process(a, b); require(a.length == b.length);', helperLoop)).length, 1);
  // Empty check helper, name notwithstanding.
  assert.equal(run(`contract C {
    function f(address[] memory a, uint256[] memory b) external {
      _checkLengths(a, b); ${LOOP}
    }
    function _checkLengths(address[] memory a, uint256[] memory b) internal pure {}
    ${HELPER}
  }`).length, 1);
  // Discarded bool check result.
  assert.equal(run(`contract C {
    function f(address[] memory a, uint256[] memory b) external {
      _lengthsMatch(a, b); ${LOOP}
    }
    function _lengthsMatch(address[] memory a, uint256[] memory b) internal pure returns (bool) {
      return a.length == b.length;
    }
    ${HELPER}
  }`).length, 1);
  // Check helper called with the wrong pair.
  assert.equal(run(`contract C {
    function f(address[] memory a, uint256[] memory b, uint256[] memory c) external {
      _checkLengths(a, c); ${LOOP}
    }
    function _checkLengths(address[] memory a, uint256[] memory b) internal pure {
      require(a.length == b.length);
    }
    ${HELPER}
  }`).length, 1);
  // Mutually recursive helpers terminate.
  const recursive = run(`contract C {
    function f(address[] memory a, uint256[] memory b) external { _one(a, b); }
    function _one(address[] memory a, uint256[] memory b) internal { _two(a, b); }
    function _two(address[] memory a, uint256[] memory b) internal {
      _one(a, b);
      for (uint256 i = 0; i < a.length; ++i) { g(a[i], b[i]); }
    }
    ${HELPER}
  }`);
  assert.equal(recursive.length, 1);
});

test('parallel-array-length: single array, offset index, and uncalled helper are not flagged (round 242)', () => {
  assert.equal(run(entry(
    'for (uint256 i = 0; i < a.length; ++i) { g(a[i], i); }',
    'address[] memory a',
  )).length, 0);
  // Offset index is a different index, unmodelled.
  assert.equal(run(entry(
    'for (uint256 i = 0; i < a.length; ++i) { g(a[i], b[i + 1]); }',
  )).length, 0);
  // Internal helper with no in-file caller: its caller
  // may check, so it is not flagged standalone.
  assert.equal(run(`contract C {
    function _process(address[] memory a, uint256[] memory b) internal { ${LOOP} }
    ${HELPER}
  }`).length, 0);
  // Assembly in the function: unmodelled, never flagged.
  assert.equal(run(entry(`assembly { } ${LOOP}`)).length, 0);
});

test('parallel-array-length: registered in getDetector and language gate (round 242)', () => {
  const { detector, source } = getDetector('solidity-parallel-array-length');
  assert.equal(source, 'solidity-parallel-array-length');
  assert.equal(typeof detector, 'function');
  const wrong = detect({ content: 'function f() {}', language: 'javascript', ...IDS });
  assert.equal(wrong.skipped, 1);
  assert.equal(wrong.findings.length, 0);
});

// --- round 257: cross-file library validator guard ---

const LIB_HEAD = '// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\n';
const VALIDATOR = `${LIB_HEAD}library ValidationLogic {
  function validateFlashloan(address[] memory assets, uint256[] memory amounts) internal pure {
    require(assets.length == amounts.length);
  }
}`;
const FLASH_MAIN = (call) => `${LIB_HEAD}import {ValidationLogic} from './ValidationLogic.sol';
contract FlashLoanLogic {
  struct Params { address[] assets; uint256[] amounts; uint256[] modes; }
  function executeFlashLoan(Params memory params) external {
    ${call}
    uint256[] memory premiums = new uint256[](params.assets.length);
    for (uint256 i = 0; i < params.assets.length; ++i) {
      premiums[i] = params.amounts[i] + params.modes[i] + uint256(uint160(params.assets[i]));
    }
  }
}`;

function runBundle(content, files, filename = 'aave/FlashLoanLogic.sol') {
  const result = detect({ content, filename, language: 'solidity', files, ...IDS });
  assert.equal(result.skipped, 0, result.errors.join('; '));
  return result.findings;
}

function bundleWith(libContent, mainContent) {
  return [
    { filename: 'aave/FlashLoanLogic.sol', content: mainContent },
    { filename: 'aave/ValidationLogic.sol', content: libContent },
  ];
}

test('parallel-array-length: cross-file library validator proves its pair, remainder stays flagged (round 257)', () => {
  const main = FLASH_MAIN('ValidationLogic.validateFlashloan(params.assets, params.amounts);');
  // The Aave shape: assets == amounts is proven
  // cross-file, modes is checked nowhere, so the
  // finding stands but narrows to modes alone.
  const partial = runBundle(main, bundleWith(VALIDATOR, main));
  assert.equal(partial.length, 1);
  assert.match(partial[0].description, /within params\.modes —/);
  assert.doesNotMatch(partial[0].description, /within params\.amounts/);
  // Without the bundle the same site is unproven for
  // both amounts and modes.
  const bare = runBundle(main, undefined);
  assert.equal(bare.length, 1);
  assert.match(bare[0].description, /within params\.amounts, params\.modes/);
  // A validator covering the whole group exempts.
  const fullLib = `${LIB_HEAD}library ValidationLogic {
    function validateFlashloan(address[] memory assets, uint256[] memory amounts, uint256[] memory modes) internal pure {
      require(assets.length == amounts.length && amounts.length == modes.length);
    }
  }`;
  const fullMain = FLASH_MAIN(
    'ValidationLogic.validateFlashloan(params.assets, params.amounts, params.modes);',
  );
  assert.equal(runBundle(fullMain, bundleWith(fullLib, fullMain)).length, 0);
  // Bool validator consumed by require, and a nested
  // same-library check helper inside the validator.
  const boolLib = `${LIB_HEAD}library ValidationLogic {
    function validateFlashloan(address[] memory assets, uint256[] memory amounts, uint256[] memory modes) internal pure returns (bool) {
      return assets.length == amounts.length && amounts.length == modes.length;
    }
  }`;
  const boolMain = FLASH_MAIN(
    'require(ValidationLogic.validateFlashloan(params.assets, params.amounts, params.modes));',
  );
  assert.equal(runBundle(boolMain, bundleWith(boolLib, boolMain)).length, 0);
  const nestedLib = `${LIB_HEAD}library ValidationLogic {
    function validateFlashloan(address[] memory assets, uint256[] memory amounts, uint256[] memory modes) internal pure {
      _checkPair(assets, amounts);
      require(amounts.length == modes.length);
    }
    function _checkPair(address[] memory a, uint256[] memory b) internal pure {
      require(a.length == b.length);
    }
  }`;
  assert.equal(runBundle(fullMain, bundleWith(nestedLib, fullMain)).length, 0);
  // Same-file library in a separate contract resolves
  // through the single-file index, no bundle needed.
  const sameFile = `${LIB_HEAD}library ValidationLogic {
    function validateFlashloan(address[] memory assets, uint256[] memory amounts, uint256[] memory modes) internal pure {
      require(assets.length == amounts.length && amounts.length == modes.length);
    }
  }
  contract FlashLoanLogic {
    struct Params { address[] assets; uint256[] amounts; uint256[] modes; }
    function executeFlashLoan(Params memory params) external {
      ValidationLogic.validateFlashloan(params.assets, params.amounts, params.modes);
      for (uint256 i = 0; i < params.assets.length; ++i) {
        params.amounts[i] += params.modes[i];
      }
    }
  }`;
  assert.equal(run(sameFile).length, 0);
});

test('parallel-array-length: cross-file dangerous twins stay flagged (round 257)', () => {
  const main = FLASH_MAIN('ValidationLogic.validateFlashloan(params.assets, params.amounts);');
  const flagged = (findings) => {
    assert.equal(findings.length, 1);
    assert.match(findings[0].description, /within params\.amounts, params\.modes/);
  };
  // Validator file absent from the bundle.
  flagged(runBundle(main, [{ filename: 'aave/FlashLoanLogic.sol', content: main }]));
  // Validator present at a path the import does not
  // resolve to.
  flagged(runBundle(main, [
    { filename: 'aave/FlashLoanLogic.sol', content: main },
    { filename: 'elsewhere/ValidationLogic.sol', content: VALIDATOR },
  ]));
  // Empty validator body, name notwithstanding.
  flagged(runBundle(main, bundleWith(
    VALIDATOR.replace('require(assets.length == amounts.length);', ''), main,
  )));
  // Validator checks the wrong pair.
  flagged(runBundle(main, bundleWith(
    VALIDATOR.replace('assets.length == amounts.length', 'assets.length == assets.length'), main,
  )));
  // Public library function: delegatecall to deployed
  // code the bundle cannot prove.
  flagged(runBundle(main, bundleWith(VALIDATOR.replace('internal pure', 'public pure'), main)));
  // Modifier on the validator may skip its body.
  flagged(runBundle(main, bundleWith(
    VALIDATOR
      .replace('library ValidationLogic {', 'library ValidationLogic {\n  modifier onlyX() { _; }')
      .replace('internal pure {', 'internal pure onlyX {'),
    main,
  )));
  // Assembly in the validator may rewrite a length.
  flagged(runBundle(main, bundleWith(
    VALIDATOR.replace(
      'require(assets.length == amounts.length);',
      'require(assets.length == amounts.length); assembly { }',
    ),
    main,
  )));
  // Possible early return before the check.
  flagged(runBundle(main, bundleWith(
    VALIDATOR.replace('require(', 'if (assets.length == 0) return; require('), main,
  )));
  // Possible early return inside a nested check helper
  // of the validator: strictness propagates.
  const nestedEarlyReturn = `${LIB_HEAD}library ValidationLogic {
    function validateFlashloan(address[] memory assets, uint256[] memory amounts) internal pure {
      _checkPair(assets, amounts);
    }
    function _checkPair(address[] memory a, uint256[] memory b) internal pure {
      if (a.length == 0) return;
      require(a.length == b.length);
    }
  }`;
  flagged(runBundle(main, bundleWith(nestedEarlyReturn, main)));
  // Overloads ambiguous at the called arity: the
  // collapsed body may not be the one that runs.
  const overloaded = `${LIB_HEAD}library ValidationLogic {
    function validateFlashloan(address[] memory assets, uint256[] memory amounts) internal pure {
      require(assets.length == amounts.length);
    }
    function validateFlashloan(uint256[] memory amounts, address[] memory assets) internal pure {}
  }`;
  flagged(runBundle(main, bundleWith(overloaded, main)));
  // A contract, not a library: qualified call is an
  // external call, not an inlined proof.
  flagged(runBundle(main, bundleWith(VALIDATOR.replace('library', 'contract'), main)));
  // Two side-effect imports defining the same library
  // name: ambiguous, resolves to nothing.
  const ambiguousMain = main.replace(
    "import {ValidationLogic} from './ValidationLogic.sol';",
    "import './ValidationLogic.sol';\nimport './OtherValidationLogic.sol';",
  );
  flagged(runBundle(ambiguousMain, [
    { filename: 'aave/FlashLoanLogic.sol', content: ambiguousMain },
    { filename: 'aave/ValidationLogic.sol', content: VALIDATOR },
    { filename: 'aave/OtherValidationLogic.sol', content: VALIDATOR },
  ]));
  // Qualifier shadowed by a parameter is a call on
  // that parameter, not on the library.
  const shadowed = FLASH_MAIN('ValidationLogic.validateFlashloan(params.assets, params.amounts);')
    .replace('Params memory params', 'Params memory params, address ValidationLogic');
  flagged(runBundle(shadowed, bundleWith(VALIDATOR, shadowed)));
  // Discarded bool validator result.
  const boolLib = `${LIB_HEAD}library ValidationLogic {
    function validateFlashloan(address[] memory assets, uint256[] memory amounts) internal pure returns (bool) {
      return assets.length == amounts.length;
    }
  }`;
  flagged(runBundle(main, bundleWith(boolLib, main)));
  // Validator called after the loop does not dominate.
  const lateMain = `${LIB_HEAD}import {ValidationLogic} from './ValidationLogic.sol';
  contract FlashLoanLogic {
    struct Params { address[] assets; uint256[] amounts; uint256[] modes; }
    function executeFlashLoan(Params memory params) external {
      for (uint256 i = 0; i < params.assets.length; ++i) {
        params.amounts[i] += params.modes[i];
      }
      ValidationLogic.validateFlashloan(params.assets, params.amounts);
    }
  }`;
  flagged(runBundle(lateMain, bundleWith(VALIDATOR, lateMain)));
});
