// Round 109 — solidity-unprotected-initializer detector tests.
//
// The detector flags an external/public `initialize()`
// that carries neither the `initializer` /
// `reinitializer` modifier nor any access control
// (no onlyOwner/role modifier, no require(msg.sender ==
// ...) check, no if-revert guard). CWE-862 (Missing
// Authorization).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detect = require('../src/detection/solidity-unprotected-initializer');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function contract(body) {
  return `contract C {
  address public owner;
  uint256 public totalSupply;

${body}
}`;
}

function finding(content) {
  const result = detect({ content, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  return result.findings[0];
}

function run(source) {
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  return result;
}

// --- positives -----------------------------------------------------------

test('unprotected-initializer: external initialize() with no modifier and no guard is flagged (round 109)', () => {
  const f = finding(contract(`
  function initialize(address next) external {
    owner = next;
    totalSupply = 1000;
  }`));
  assert.equal(f.discovery_tool, 'solidity-unprotected-initializer');
  assert.equal(f.cwe_id, 'CWE-862');
  assert.equal(f.vulnerability_type, 'broken access control');
  assert.equal(f.severity, 'high');
  assert.match(f.title, /initialize/);
  assert.equal(f.evidence[0].kind, 'unprotected-initializer');
  assert.equal(f.evidence[0].function, 'initialize');
  assert.equal(f.evidence[0].contract, 'C');
  assert.match(f.finding_id, /^solidity-unprotected-initializer-[0-9a-f]{16}$/);
});

test('unprotected-initializer: public initialize() with no modifier and no guard is flagged (round 109)', () => {
  const f = finding(contract(`
  function initialize(address next) public {
    owner = next;
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
});

test('unprotected-initializer: initialize() with only a non-guard modifier is flagged (round 109)', () => {
  const f = finding(contract(`
  function initialize(address next) external nonReentrant {
    owner = next;
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
  assert.deepEqual(f.evidence[0].modifiers, ['nonReentrant']);
});

// --- negatives: protected ------------------------------------------------

test('unprotected-initializer: initialize() with the initializer modifier is not flagged (round 109)', () => {
  const result = run(contract(`
  function initialize(address next) external initializer {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: initialize() with the reinitializer modifier is not flagged (round 109)', () => {
  const result = run(contract(`
  function initialize(address next) external reinitializer(2) {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: initialize() with onlyOwner but no initializer modifier is not flagged (round 109)', () => {
  // Both protections missing is required: onlyOwner alone
  // keeps the function callable only by the owner, so the
  // missing `initializer` modifier is a lesser issue.
  const result = run(contract(`
  function initialize(address next) external onlyOwner {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: initialize() with a require(msg.sender == ...) guard is not flagged (round 109)', () => {
  const result = run(contract(`
  function initialize(address next) external {
    require(msg.sender == owner, "not owner");
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: initialize() with initializer modifier AND onlyOwner is not flagged (round 109)', () => {
  const result = run(contract(`
  function initialize(address next) external initializer onlyOwner {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

// --- negatives: one-shot boolean-flag guard (round 179) -------------------

function flagContract(body) {
  return `contract C {
  bool internal initialized;
  address public owner;
  uint256 public count;

${body}
}`;
}

test('unprotected-initializer: initialize() with a one-shot bool flag (check then set) is not flagged (round 179)', () => {
  // The FaultDisputeGame shape (op-contracts anchor
  // e50f6546): no `initializer` modifier, no access
  // control — yet the second call reverts on
  // `if (initialized) revert AlreadyInitialized();`
  // because the body sets `initialized = true;`.
  const result = run(flagContract(`
  function initialize(address next) public payable {
    if (initialized) revert AlreadyInitialized();
    owner = next;
    initialized = true;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: one-shot bool flag with a block-form revert is not flagged (round 179)', () => {
  const result = run(flagContract(`
  function initialize(address next) external {
    if (initialized) { revert AlreadyInitialized(); }
    owner = next;
    initialized = true;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: one-shot bool flag with other statements between check and set is not flagged (round 179)', () => {
  const result = run(flagContract(`
  function initialize(address next) external {
    if (initialized) revert AlreadyInitialized();
    owner = next;
    count = 1;
    initialized = true;
  }`));
  assert.equal(result.findings.length, 0);
});

// --- pins: incomplete or mis-ordered flag guards stay flagged -------------

test('unprotected-initializer: flag check WITHOUT the set is still flagged (round 179)', () => {
  // A broken guard: the flag never flips, so the check
  // reverts every call — or the flag is set elsewhere
  // and this function does not prove one-shot-ness.
  const f = finding(flagContract(`
  function initialize(address next) external {
    if (initialized) revert AlreadyInitialized();
    owner = next;
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
});

test('unprotected-initializer: flag set WITHOUT the check is still flagged (round 179)', () => {
  const f = finding(flagContract(`
  function initialize(address next) external {
    owner = next;
    initialized = true;
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
});

test('unprotected-initializer: flag set BEFORE the check is still flagged (round 179)', () => {
  // The set runs first, so the check would revert the
  // very first call — the order proves nothing.
  const f = finding(flagContract(`
  function initialize(address next) external {
    initialized = true;
    if (initialized) revert AlreadyInitialized();
    owner = next;
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
});

test('unprotected-initializer: flag set nested in a branch is still flagged (round 179)', () => {
  // The set may not run, so re-initialization stays
  // possible on the path that skips it.
  const f = finding(flagContract(`
  function initialize(address next, bool flag) external {
    if (initialized) revert AlreadyInitialized();
    owner = next;
    if (flag) {
      initialized = true;
    }
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
});

test('unprotected-initializer: check and set on DIFFERENT flags are still flagged (round 179)', () => {
  const f = finding(`contract C {
  bool internal initialized;
  bool internal done;
  address public owner;

  function initialize(address next) external {
    if (initialized) revert AlreadyInitialized();
    owner = next;
    done = true;
  }
}`);
  assert.equal(f.evidence[0].function, 'initialize');
});

test('unprotected-initializer: require(!flag) one-shot guard is not flagged (round 199)', () => {
  // The LidoLend / IrmRouter shape (round 145 audit, FP
  // sweep rounds 153-198): the require form of the
  // round-179 if-revert idiom, left for a later round
  // then and recognized now. Check before set, same
  // flag — the second call reverts.
  const result = run(flagContract(`
  function initialize(address next) external {
    require(!initialized, "already initialized");
    owner = next;
    initialized = true;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: require(!flag) WITHOUT the set is still flagged (round 199)', () => {
  const f = finding(flagContract(`
  function initialize(address next) external {
    require(!initialized, "already initialized");
    owner = next;
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
});

test('unprotected-initializer: require(flag) wrong polarity is still flagged (round 199)', () => {
  // Demanding the flag already be true is not a
  // one-shot guard — it proves nothing about the
  // second call.
  const f = finding(flagContract(`
  function initialize(address next) external {
    require(initialized, "not initialized");
    owner = next;
    initialized = true;
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
});

test('unprotected-initializer: flag set BEFORE require(!flag) is still flagged (round 199)', () => {
  const f = finding(flagContract(`
  function initialize(address next) external {
    initialized = true;
    require(!initialized, "already initialized");
    owner = next;
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
});

test('unprotected-initializer: compound require(!flag && x) is still flagged (round 199)', () => {
  // Only the exact negated bare flag as the first
  // require argument is the recognized shape.
  const f = finding(flagContract(`
  function initialize(address next) external {
    require(!initialized && next != address(0), "already initialized");
    owner = next;
    initialized = true;
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
});

test('unprotected-initializer: flag check on a non-bool state variable is still flagged (round 179)', () => {
  const f = finding(`contract C {
  uint256 internal initialized;
  address public owner;

  function initialize(address next) external {
    if (initialized) revert AlreadyInitialized();
    owner = next;
    initialized = true;
  }
}`);
  assert.equal(f.evidence[0].function, 'initialize');
});

test('unprotected-initializer: flag check on a parameter (not a state variable) is still flagged (round 179)', () => {
  const f = finding(flagContract(`
  function initialize(address next, bool flag) external {
    if (flag) revert AlreadyInitialized();
    owner = next;
    flag = true;
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
});

// --- negatives: not externally callable / not initialize -----------------

test('unprotected-initializer: internal initialize() is not flagged (round 109)', () => {
  const result = run(contract(`
  function initialize(address next) internal {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: initialize() with no visibility qualifier (internal by default) is not flagged (round 109)', () => {
  const result = run(contract(`
  function initialize(address next) {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: interface initialize() without a body is not flagged (round 109)', () => {
  const result = run(`interface IInit {
  function initialize(address next) external;
}`);
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: a function NOT named initialize is not flagged by this detector (round 109)', () => {
  // A setup() that writes state with no guard is the
  // access-control detector's job, not this one's.
  const result = run(contract(`
  function setup(address next) external {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

// --- pins ----------------------------------------------------------------

test('unprotected-initializer: onlyInitializing alone IS counted as protection (round 180, overturns the round-109 pin)', () => {
  // Round 109 pinned this as flagged: onlyInitializing was
  // read as a lifecycle modifier for functions called DURING
  // initialization, and treating it as a guard was thought
  // to hide a genuinely unprotected entry point behind an
  // unusual pattern. Round 180 overturns the pin on OZ
  // semantics: onlyInitializing reverts on any direct
  // external call (NotInitializing) — _initializing is true
  // only while an initializer/reinitializer-guarded function
  // executes — so an initialize() carrying it is not an
  // entry point at all; it runs only nested inside a
  // one-shot initializer call. The real-world shape is
  // VaultBridgeTokenInitializer.initialize (Agglayer
  // vault-bridge, round 180).
  const result = run(contract(`
  function initialize(address next) external onlyInitializing {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: onlyInitializing + nonReentrant (the exact VaultBridgeTokenInitializer shape, round 180)', () => {
  const result = run(contract(`
  function initialize(address next) external onlyInitializing nonReentrant {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

// --- envelope / errors ---------------------------------------------------

test('unprotected-initializer: batch input scans each result and forces the batch tool (round 109)', () => {
  const result = detect({
    tool: 'scanner',
    results: [
      { content: contract(`
  function initialize(address next) external {
    owner = next;
  }`), language: 'solidity', ...IDS },
      { content: contract(`
  function initialize(address next) external initializer {
    owner = next;
  }`), language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'scanner');
  assert.equal(result.skipped, 0);
});

test('unprotected-initializer: unparseable Solidity is skipped, not thrown (round 109)', () => {
  const result = detect({ content: 'contract C { function f( }', language: 'solidity', ...IDS });
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 1);
  assert.match(result.errors[0], /failed to parse content as Solidity/);
});

test('unprotected-initializer: content over the cap is skipped (round 109)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 1);
  assert.match(result.errors[0], /exceeds the .* character limit/);
});

test('unprotected-initializer: a non-Solidity language is skipped (round 109)', () => {
  const result = detect({ content: 'const x = 1;', language: 'javascript', ...IDS });
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 1);
  assert.match(result.errors[0], /not Solidity/);
});

test('unprotected-initializer: a non-object input throws DETECTOR_INVALID_INPUT (round 109)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('contract C {}'), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect([]), /DETECTOR_INVALID_INPUT/);
});

// --- round 181: super.initialize() delegation (PDG, r179) -------------------

test('unprotected-initializer: an initialize() delegating to a flag-guarded super.initialize() is not flagged (round 181)', () => {
  const result = detect({
    content: `contract Base {
  bool internal initialized;
  function initialize() public {
    if (initialized) revert AlreadyInitialized();
    initialized = true;
  }
}
contract Child is Base {
  function initialize() public {
    super.initialize();
  }
}`,
    language: 'solidity', ...IDS,
  });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: an initialize() delegating to a modifier-guarded super.initialize() is not flagged (round 181)', () => {
  const result = detect({
    content: `contract Base {
  function initialize() public initializer {
  }
}
contract Child is Base {
  function initialize() public {
    super.initialize();
  }
}`,
    language: 'solidity', ...IDS,
  });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: an initialize() delegating to an unguarded super.initialize() stays flagged (round 181)', () => {
  const result = detect({
    content: `contract Base {
  function initialize() public {
  }
}
contract Child is Base {
  function initialize() public {
    super.initialize();
  }
}`,
    language: 'solidity', ...IDS,
  });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  // Both the base and the child initialize() are
  // unguarded — the delegation adds no protection.
  assert.equal(result.findings.length, 2);
  assert.ok(result.findings.some((f) => f.evidence[0].contract === 'Child'));
});

test('unprotected-initializer: an initialize() with no super call stays flagged (round 181)', () => {
  const f = finding(contract(`
  function initialize() public {
    totalSupply = 1;
  }`));
  assert.equal(f.evidence[0].function, 'initialize');
});

// --- round 188: cross-file super.initialize() delegation (PDG, r179) ------
//
// The same delegation as round 181, but the base lives in ANOTHER
// file — the real PDG/FDG shape (FaultDisputeGame in
// src/dispute/FaultDisputeGame.sol, PermissionedDisputeGame in
// src/dispute/PermissionedDisputeGame.sol). The detector resolves
// it only when the caller supplies a file index in-process
// (`buildFileIndex` over the repo tree); round 190 adds the
// record path (`record.files`, see the round-190 section below),
// so a record-based sweep can carry the index too.

const { buildFileIndex } = require('../src/detection/sol-file-index.js');

const FDG = `contract FaultDisputeGame {
  bool internal initialized;
  function initialize() public {
    if (initialized) revert AlreadyInitialized();
    initialized = true;
  }
}`;

const PDG = `import {FaultDisputeGame} from "./FaultDisputeGame.sol";
contract PermissionedDisputeGame is FaultDisputeGame {
  function initialize() public {
    super.initialize();
  }
}`;

function pdgIndex() {
  return buildFileIndex([
    { file: 'src/dispute/PermissionedDisputeGame.sol', content: PDG },
    { file: 'src/dispute/FaultDisputeGame.sol', content: FDG },
  ]);
}

test('unprotected-initializer: a cross-file delegation to a flag-guarded super.initialize() is not flagged with a file index (round 188)', () => {
  const result = detect({
    content: PDG, language: 'solidity',
    fileIndex: pdgIndex(), filename: 'src/dispute/PermissionedDisputeGame.sol', ...IDS,
  });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: the same cross-file delegation stays flagged without a file index (round 188)', () => {
  const result = detect({ content: PDG, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].contract, 'PermissionedDisputeGame');
});

test('unprotected-initializer: a cross-file delegation to an unguarded super.initialize() stays flagged with a file index (round 188)', () => {
  const index = buildFileIndex([
    { file: 'src/dispute/PermissionedDisputeGame.sol', content: PDG },
    { file: 'src/dispute/FaultDisputeGame.sol', content: `contract FaultDisputeGame {
  function initialize() public {
  }
}` },
  ]);
  const result = detect({
    content: PDG, language: 'solidity',
    fileIndex: index, filename: 'src/dispute/PermissionedDisputeGame.sol', ...IDS,
  });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].contract, 'PermissionedDisputeGame');
});

test('unprotected-initializer: a cross-file delegation to a modifier-guarded super.initialize() is not flagged with a file index (round 188)', () => {
  const index = buildFileIndex([
    { file: 'src/dispute/PermissionedDisputeGame.sol', content: PDG },
    { file: 'src/dispute/FaultDisputeGame.sol', content: `contract FaultDisputeGame {
  function initialize() public initializer {
  }
}` },
  ]);
  const result = detect({
    content: PDG, language: 'solidity',
    fileIndex: index, filename: 'src/dispute/PermissionedDisputeGame.sol', ...IDS,
  });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: an ambiguous cross-file base stays flagged with a file index (round 188)', () => {
  const index = buildFileIndex([
    { file: 'src/dispute/PermissionedDisputeGame.sol', content: PDG },
    { file: 'src/dispute/FaultDisputeGame.sol', content: FDG },
    { file: 'src/dispute/anchor/FaultDisputeGame.sol', content: FDG },
  ]);
  const result = detect({
    content: PDG, language: 'solidity',
    fileIndex: index, ...IDS,
  });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  // No filename is given, so the import graph cannot select
  // between the two FaultDisputeGame copies — the delegation
  // stays flagged rather than picking a definition.
  assert.equal(result.findings.length, 1);
});

test('unprotected-initializer: a fileIndex husk (JSON round-trip) is treated as no index (round 188)', () => {
  // What `runDetector` does to a record: JSON round-trips it,
  // dropping the index's methods. The detector must fall back
  // to single-file analysis, not crash and not suppress.
  const husk = JSON.parse(JSON.stringify({ fileIndex: pdgIndex() }));
  const result = detect({
    content: PDG, language: 'solidity', fileIndex: husk.fileIndex, ...IDS,
  });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 1);
});

// --- round 190: the record path (record.files) ---------------------------
//
// Round 188 left the record path open: `runDetector` JSON
// round-trips the record and drops a live index, so a
// record-based sweep still flagged the PDG delegation. Round
// 190 closes it — the record carries its project files
// serializably as `record.files: [{ filename, content }]`
// and the detector rebuilds the live index from them on every
// scan (`fileIndexForRecord`). The tests below go through
// `runDetector` (the real JSON round-trip), not a direct
// in-process call.

const { runDetector } = require('../src/detection/detector.js');

test('unprotected-initializer: a cross-file delegation suppresses through record.files via runDetector (round 190)', () => {
  const result = runDetector(detect, {
    content: PDG, language: 'solidity',
    filename: 'src/dispute/PermissionedDisputeGame.sol',
    files: [
      { filename: 'src/dispute/PermissionedDisputeGame.sol', content: PDG },
      { filename: 'src/dispute/FaultDisputeGame.sol', content: FDG },
    ],
    ...IDS,
  }, IDS);
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 0);
});

test('unprotected-initializer: record.files without the primary file still flags (round 190)', () => {
  // The primary file itself must be listed among `files`
  // for import resolution to find it — a siblings-only set
  // cannot resolve the child's own import.
  const result = runDetector(detect, {
    content: PDG, language: 'solidity',
    filename: 'src/dispute/PermissionedDisputeGame.sol',
    files: [{ filename: 'src/dispute/FaultDisputeGame.sol', content: FDG }],
    ...IDS,
  }, IDS);
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 1);
});

test('unprotected-initializer: a record without files still flags through runDetector (round 190)', () => {
  const result = runDetector(detect, {
    content: PDG, language: 'solidity',
    filename: 'src/dispute/PermissionedDisputeGame.sol', ...IDS,
  }, IDS);
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 1);
});

test('unprotected-initializer: hostile record.files values fall back to single-file analysis without crashing (round 190)', () => {
  const cases = [
    { files: 'not-an-array' },
    { files: [null, 'not-an-entry', { filename: 'x.sol' }, { filename: 'x.sol', content: 42 }] },
    { files: [{ filename: 'src/dispute/FaultDisputeGame.sol', content: 'this is not solidity {{{' }] },
    // Wrong key (`file` instead of `filename`) is malformed.
    { files: [{ file: 'src/dispute/FaultDisputeGame.sol', content: FDG }] },
    // Over the 200-file cap: the whole set is refused, never
    // partially indexed.
    { files: Array.from({ length: 201 }, (_, i) => ({ filename: `f${i}.sol`, content: FDG })) },
  ];
  for (const extra of cases) {
    const result = runDetector(detect, {
      content: PDG, language: 'solidity',
      filename: 'src/dispute/PermissionedDisputeGame.sol', ...extra, ...IDS,
    }, IDS);
    assert.equal(result.skipped, 0, JSON.stringify(result.errors));
    assert.deepEqual(result.errors, []);
    assert.equal(result.findings.length, 1, JSON.stringify(extra).slice(0, 80));
  }
});

test('unprotected-initializer: the detector never mutates the caller record (round 190)', () => {
  const record = {
    content: PDG, language: 'solidity',
    filename: 'src/dispute/PermissionedDisputeGame.sol',
    files: [
      { filename: 'src/dispute/PermissionedDisputeGame.sol', content: PDG },
      { filename: 'src/dispute/FaultDisputeGame.sol', content: FDG },
    ],
    ...IDS,
  };
  const before = JSON.parse(JSON.stringify(record));
  const result = runDetector(detect, record, IDS);
  assert.equal(result.findings.length, 0);
  assert.deepEqual(record, before);
});
