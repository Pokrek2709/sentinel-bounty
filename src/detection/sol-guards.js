// Shared Solidity analysis helpers (Phase 5, round 109):
// the pieces the Solidity detectors share — a generic
// expression walker, the access-control guard check
// (modifiers + body guards), and the effective state
// variables of a contract (own + same-file bases).
//
// This is the Solidity-side analogue of the shared
// JavaScript taint engine: the two round-109 detectors
// both need "is this function guarded?", and duplicating
// that rule in two files would let the two detectors
// drift apart (the exact bug the taint-engine extraction
// fixed in round 101). The reentrancy detector (round
// 108) keeps its own copies — it predates this module
// and its segment walker is specific to call-then-write
// ordering; do not refactor it in this round.
//
// A guard is one of:
//   - a modifier from ACCESS_MODIFIERS (onlyOwner, role
//     modifiers, ...), or
//   - a modifier whose own body is guarded, or which
//     calls a known-guarded internal auth helper on every
//     path (round 128 — delegation, e.g. `onlyGovernor`
//     calling `_onlyGovernor()`; needs the contract
//     context), or
//   - `require(msg.sender == <x>)` (or `<x> == msg.sender`)
//     anywhere in the body, or
//   - `require(<role-call>(..., msg.sender))` — hasRole /
//     isAdmin / isAuthorized / isWhitelisted /
//     isGovernor / isGovernorOrGuardian (round 128), or
//   - `require(<sender-check-helper>(...))` — an internal
//     helper in the same contract (or same-file base) whose
//     own body contains a `msg.sender == <x>` comparison
//     (round 163 — e.g. Lido's `_isSenderAuthorized`, which
//     returns `msg.sender == onBehalf || ...`), or
//   - `require(<recovered> == <expected>)` where `<recovered>`
//     is a local assigned from `ecrecover(...)` in the same
//     body — a signature authorization (round 163, e.g.
//     Morpho's `setAuthorizationWithSig`), or
//   - `if (msg.sender != <x>) revert(...)` (or the revert
//     in the else branch), or
//   - `if (!<role-call>(..., msg.sender)) revert(...)`
//     (round 128 — a negated role call; the revert must
//     sit in the consequent), or
//   - `if (!<sender-check-helper>(...)) revert(...)` (round
//     163 — the same negated shape, for a bool-returning
//     sender-check helper, e.g. GuardianSignals'
//     `heartbeat`), or
//   - a call to a known-guarded internal auth helper on
//     every path in the body (round 128 —
//     `_onlyGovernor()` / `_onlyGuardian()` as a
//     statement, or in both branches of an if/else), or
//   - a call to a reverting auth helper known by name
//     (`_checkAuthorized`, round 163 — Lido's
//     OwnerManagerBase helper, defined in a base contract
//     in another file, so same-file resolution cannot see
//     its body; the `_assertOnly*` ProxyAdmin asserts,
//     round 177 — same shape) on every path in the body.
//
// Deliberately NOT guards (pinned by tests in the two
// detector files):
//   - `require(tx.origin == ...)` — tx.origin is the
//     wrong check (round 110 territory); a function
//     guarded only by tx.origin is still flagged.
//   - `assert(msg.sender == ...)` — assert is for
//     invariants, not authorization.
//   - `nonReentrant` — a reentrancy guard, not access
//     control.
//   - `whenNotPaused` — a circuit breaker, not access
//     control.
//   - `onlyInitializing` — a lifecycle modifier, not an
//     authorization check (see the initializer doc).
'use strict';

// Modifiers that count as access control. An explicit
// allow-list, not a prefix rule: `only*` would also
// match `onlyAfter` / `onlyDuring` (time locks, not
// authorization), and a time lock is not an access
// check. `onlyGovernor` / `onlyGuardian` joined in round
// 128: Merkl's Distributor guards its governance
// functions with `onlyGovernor`, and the symmetric
// guardian role (`_onlyGuardian`) is the same shape.
// `onlyRecoverer` joined in round 163 (G-12): Lido's
// AssetRecoverer gates every recovery function with
// `onlyRecoverer`, whose body delegates the permission
// check to the virtual `_checkRecoverer()` implemented
// by the inheriting contract (another file), so the
// check itself is not visible to same-file resolution.
// The name joins the list on the same basis as the rest
// of it: a modifier whose name asserts a single
// authorized role.
// `onlyOtherBridge` joined in round 177: the OP Stack
// messenger-auth modifier — `require(msg.sender ==
// address(messenger) && messenger.xDomainMessageSender()
// == address(otherBridge))`, defined in StandardBridge /
// ERC721Bridge in another file, so same-file resolution
// never sees its body. The name asserts a single
// authorized caller (the bridge on the other chain,
// relayed through the messenger); a function carrying it
// can only be entered by that bridge. Same basis as
// `onlyRecoverer` above.
// `onlyEOA` joined in round 178: the OP Stack
// EOA-only modifier — `require(EOA.isSenderEOA(),
// "StandardBridge: function can only be called from an
// EOA")`, verified at StandardBridge.sol:105-108,
// op-contracts/v9.0.0. `EOA.isSenderEOA()` (libraries/
// EOA.sol:15-45 at the same tag) returns true iff
// `msg.sender == tx.origin`, or the sender is an
// EIP-7702 delegated EOA (23-byte code starting
// 0xEF0100). So `onlyEOA` is a caller-CLASS restriction
// (EOAs only), not authorization to a single party —
// any EOA passes it, on the same basis the list already
// accepts `onlyWhitelisted` (any whitelisted party
// passes). Residual risk, stated plainly: an
// `onlyEOA`-guarded sensitive function with no other
// binding (no caller funding, no ownership check) would
// be missed the same way a broad-whitelist function is.
// The r178 close is `StandardBridge.bridgeERC20` — a
// caller-funded deposit, so the funding, not the
// modifier alone, is what makes that finding a false
// positive; `bridgeERC20To` carries NO `onlyEOA` and
// stays flagged (see the access-control doc, round 178).
// Note the tx.origin interplay: the EOA check itself
// compares `msg.sender == tx.origin`, but it lives in
// another file, so the tx.origin detector (which scans
// only the record's file) never sees it — a function
// guarded only by `onlyEOA` is silent in both detectors.
const ACCESS_MODIFIERS = new Set([
  'onlyOwner', 'onlyAdmin', 'onlyRole', 'onlyGovernance',
  'onlyGovernor', 'onlyGuardian',
  'onlyMinter', 'onlyPauser', 'onlyOperator', 'onlyManager',
  'onlyAuthorized', 'onlyWhitelisted', 'onlySelf', 'onlyRecoverer',
  'onlyOtherBridge', 'onlyEOA',
  'authorized', 'requiresAuth',
]);

// Function calls that count as role checks when they
// appear inside a require and mention msg.sender:
// `require(hasRole(MINTER_ROLE, msg.sender))`.
// `isGovernor` / `isGovernorOrGuardian` joined in round
// 128: Merkl's access-control manager exposes exactly
// these, and `_onlyGovernor` / `_onlyGuardian` are built
// on them.
// `isEntity` joined in round 144: Symbiotic's network
// registry exposes exactly this, and
// `BaseDelegator.setMaxNetworkLimit` is gated on it (FP
// corpus pattern 22). The name is generic — the same
// name-based trade-off the set already accepts for
// `isWhitelisted` et al.; a require / if-revert on
// `isEntity(msg.sender)` IS a membership gate by
// construction.
const ROLE_CALLS = new Set([
  'hasRole', 'hasRoleOr', 'isAdmin', 'isAuthorized', 'isWhitelisted',
  'isGovernor', 'isGovernorOrGuardian', 'isEntity',
]);

// `REVERTING_AUTH_HELPERS_BY_NAME` — internal auth
// helpers the detector cannot resolve from a body alone,
// named explicitly because their definitions live in a
// base contract in ANOTHER file, so same-file resolution
// never sees them. A bare-statement call to one counts
// as a guard, on the same name-based trade-off the set
// above already accepts for `isEntity` et al.: another
// codebase could define a helper of this name with
// different semantics, but the name plus the
// zero-argument internal-view shape is the Lido two-role
// base helper. When the helper IS defined in the same
// file (or a same-file base), the definition wins: the
// name joins the guarded-helper set only when no visible
// definition exists, so a visible body is never
// overruled by the name (see bodyAuthCallGuard). A void
// helper cannot appear inside a `require` — only the
// bare-statement path uses this set.
//
// `_checkAuthorized` (round 163): Lido OwnerManagerBase,
// `require(msg.sender == owner || msg.sender ==
// manager)`.
//
// `_assertOnlyProxyAdminOwner`, `_assertOnlyProxyAdmin`,
// `_assertOnlyProxyAdminOrProxyAdminOwner` (round 177):
// the OP Stack ProxyAdminOwnedBase asserts — each
// reverts unless msg.sender is the proxy admin, its
// owner, or either (verified against
// ProxyAdminOwnedBase.sol:89-106 at
// op-contracts/v9.0.0). Same discipline as
// `_checkAuthorized`: the name joins only when no
// visible definition exists.
const REVERTING_AUTH_HELPERS_BY_NAME = new Set([
  '_checkAuthorized',
  '_assertOnlyProxyAdminOwner',
  '_assertOnlyProxyAdmin',
  '_assertOnlyProxyAdminOrProxyAdminOwner',
]);

// --- generic walkers -----------------------------------------------------

// Walk an expression tree, calling `visit(node)` on every
// node (pre-order). Generic: any object with a `type`
// string is a node; arrays and plain objects are recursed
// into. ASTs are trees, so no cycle guard is needed.
function walkExpression(node, visit) {
  if (!node || typeof node !== 'object') return;
  visit(node);
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) {
      for (const item of value) walkExpression(item, visit);
    } else if (value && typeof value === 'object' && value.type) {
      walkExpression(value, visit);
    }
  }
}

// Walk a statement list, calling `visit(statement)` on
// every statement node and recursing into nested blocks,
// branches, and loop bodies. Expression-only positions
// (for-test, for-update, return argument) are NOT
// statements and are not visited — callers that need
// them should walkExpression the statement they came
// from.
function walkStatements(statements, visit) {
  for (const statement of statements || []) {
    if (!statement || typeof statement !== 'object') continue;
    visit(statement);
    switch (statement.type) {
      case 'BlockStatement':
        walkStatements(statement.body, visit);
        break;
      case 'UncheckedBlock':
        // UncheckedBlock wraps a BlockStatement.
        walkStatements(statement.body ? statement.body.body : [], visit);
        break;
      case 'IfStatement':
        walkStatements([statement.consequent], visit);
        if (statement.alternate) walkStatements([statement.alternate], visit);
        break;
      case 'ForStatement':
        if (statement.init) walkStatements([statement.init], visit);
        walkStatements([statement.body], visit);
        break;
      case 'WhileStatement':
      case 'DoWhileStatement':
        walkStatements([statement.body], visit);
        break;
      default:
        break;
    }
  }
}

// --- msg.sender predicates -----------------------------------------------

function isMsgSender(node) {
  return !!node && node.type === 'MemberExpression' && !node.computed
    && node.object && node.object.type === 'Identifier' && node.object.name === 'msg'
    && node.property && node.property.type === 'Identifier' && node.property.name === 'sender';
}

// The name of a call's callee: a plain identifier, or the
// property of a member expression (`x.hasRole` -> 'hasRole').
// Anything else (a call result, an index) has no name.
function callName(call) {
  if (!call || !call.callee) return null;
  if (call.callee.type === 'Identifier') return call.callee.name;
  if (call.callee.type === 'MemberExpression' && !call.callee.computed
    && call.callee.property && call.callee.property.type === 'Identifier') {
    return call.callee.property.name;
  }
  return null;
}

// Does this expression tree contain a `msg.sender == <x>`
// (or `<x> == msg.sender`) comparison?
function containsSenderEquality(node) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type !== 'BinaryExpression' || current.operator !== '==') return;
    if (isMsgSender(current.left) || isMsgSender(current.right)) found = true;
  });
  return found;
}

// Does this expression tree contain a `msg.sender != <x>`
// (or `<x> != msg.sender`) comparison?
function containsSenderInequality(node) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type !== 'BinaryExpression' || current.operator !== '!=') return;
    if (isMsgSender(current.left) || isMsgSender(current.right)) found = true;
  });
  return found;
}

// Identity-registry conjunction guard (round 199): an
// if-revert whose test is a conjunction (`&&`, one or
// more conjuncts) where EVERY conjunct is a negative
// identity-registry check keyed by `msg.sender` — a
// mapping keyed by the caller compared `== 0` (no
// entry) or `!= <non-zero>` (entry is not the expected
// value). Passing the guard therefore requires a
// positive registry entry for the caller: the
// whitelist / signed-terms gate shape. Strict on
// purpose: a conjunct that is anything else (a
// caller-chosen parameter comparison, a plain boolean)
// breaks the shape, because passing could then be
// arranged without any registry entry; and a conjunct
// keyed by `tx.origin` breaks it too — the Merkl
// `hasSigned` modifier (round 129 audit) admits the
// origin as an alternative identity, and treating it
// as a guard would bless tx.origin authorization
// (deliberate round-181 decision, kept: those three
// findings stay open, and the tx-origin detector flags
// the modifier separately). This proves the caller is
// registered, not that the registration is sufficient
// authorization — the human reviewer judges
// sufficiency, as with every guard here.
function identityRegistryKey(node) {
  if (!node || node.type !== 'MemberExpression' || !node.computed) return null;
  if (isMsgSender(node.property)) return 'sender';
  if (isTxOrigin(node.property)) return 'origin';
  return null;
}

function isNegativeIdentityCheck(node) {
  if (!node || node.type !== 'BinaryExpression') return null;
  if (node.operator !== '==' && node.operator !== '!=') return null;
  const leftKey = identityRegistryKey(node.left);
  const rightKey = identityRegistryKey(node.right);
  const key = leftKey || rightKey;
  if (!key) return null;
  const other = leftKey ? node.right : node.left;
  // `registry[identity] == 0`: no entry. `registry[identity]
  // != <non-zero>`: entry is not the expected value.
  // The opposite polarities (`!= 0`, `== <non-zero>`)
  // revert for REGISTERED callers — backwards, no guard.
  if (node.operator === '==' && isZeroValue(other)) return key;
  if (node.operator === '!=' && !isZeroValue(other)) return key;
  return null;
}

function isIdentityRegistryConjunction(test) {
  if (!test) return false;
  const conjuncts = [];
  (function flatten(node) {
    if (node && node.type === 'BinaryExpression' && node.operator === '&&') {
      flatten(node.left);
      flatten(node.right);
    } else {
      conjuncts.push(node);
    }
  })(test);
  for (const conjunct of conjuncts) {
    if (isNegativeIdentityCheck(conjunct) !== 'sender') return false;
  }
  return conjuncts.length > 0;
}

// Does this expression tree mention msg.sender at all?
function mentionsSender(node) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (isMsgSender(current)) found = true;
  });
  return found;
}

// Does this subtree contain a `revert` — a RevertStatement
// (the parser's node for `revert ...;`, added round 109),
// or a `revert(...)` call (kept for robustness: a record
// hand-built outside the parser could carry one)?
function containsRevertCall(node) {
  if (!node) return false;
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type === 'RevertStatement') { found = true; return; }
    if (current.type === 'CallExpression'
      && current.callee && current.callee.type === 'Identifier'
      && current.callee.name === 'revert') found = true;
  });
  return found;
}

// --- access-control guard ------------------------------------------------

// Does this expression tree contain a NEGATED role call
// mentioning msg.sender — `!isGovernor(msg.sender)` (or
// `!(isGovernor(msg.sender) && ...)`)? A negated role
// call in an if-test that reverts means the role is
// NECESSARY to proceed past the check: the caller must
// hold the role (and every other `&&` conjunct) or the
// call reverts. An `||` under the negation does NOT
// count — `!(isGovernor(x) || y)` can be satisfied by
// `y`, so the role is not necessary there. (Round 128:
// Merkl Distributor's `_onlyGovernor` and `updateTree`
// guards are exactly this shape.)
function containsNegatedRoleCall(node) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type !== 'UnaryExpression' || current.operator !== '!') return;
    if (negatedRoleCallHolds(current.argument)) found = true;
  });
  return found;
}

// Under a `!`, a role call mentioning msg.sender counts
// only when every operator between the `!` and the call
// is `&&` (the call is a conjunct, so it is necessary).
function negatedRoleCallHolds(node) {
  return negatedCallHolds(node, ROLE_CALLS, true);
}

// Under a `!`, a call counts only when every operator
// between the `!` and the call is `&&` (the call is a
// conjunct, so it is necessary). When `needsSender` is
// true the call must also mention msg.sender (the role
// shape); a sender-check helper already proves its
// sender dependence through its body, so its call sites
// pass `needsSender: false` and any argument counts.
function negatedCallHolds(node, names, needsSender) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'CallExpression') {
    const name = callName(node);
    if (!name || !names.has(name)) return false;
    return needsSender ? mentionsSender(node) : true;
  }
  if (node.type === 'BinaryExpression' && node.operator === '&&') {
    return negatedCallHolds(node.left, names, needsSender)
      || negatedCallHolds(node.right, names, needsSender);
  }
  return false;
}

// Does this expression tree contain a NEGATED call to one
// of `names` — `!_isSenderAuthorized(x)` (or
// `!(_isSenderAuthorized(x) && ...)`)? The call must sit
// under the `!` with only `&&` between them, so it is a
// necessary condition for proceeding (see
// containsNegatedRoleCall).
function containsNegatedCall(node, names) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type !== 'UnaryExpression' || current.operator !== '!') return;
    if (negatedCallHolds(current.argument, names, false)) found = true;
  });
  return found;
}

// Does this expression tree contain a call to one of
// `names` that is NOT under a negation — a `!` flips the
// sense, so `require(!helper(...))` demands the caller
// NOT pass the helper and must never count as a guard.
// `!!` flips back, so the negation flag toggles instead
// of sticking. Any other operator (`&&`, `||`, `==`) is
// transparent: the existing role-call rule is equally
// loose there, and this helper only hardens the `!`
// case.
function containsUnnegatedCall(node, names) {
  let found = false;
  const visit = (current, negated) => {
    if (found || !current || typeof current !== 'object') return;
    if (current.type === 'UnaryExpression' && current.operator === '!') {
      visit(current.argument, !negated);
      return;
    }
    if (current.type === 'CallExpression') {
      const name = callName(current);
      if (name && names.has(name) && !negated) { found = true; return; }
    }
    for (const value of Object.values(current)) {
      if (Array.isArray(value)) {
        for (const item of value) visit(item, negated);
      } else if (value && typeof value === 'object' && value.type) {
        visit(value, negated);
      }
    }
  };
  visit(node, false);
  return found;
}

// The locals of this body that are assigned from an
// `ecrecover(...)` call — by declaration
// (`address signatory = ecrecover(...)`) or by assignment
// (`signatory = ecrecover(...)`). A require that equates
// one of these locals with an expected address is a
// signature authorization (round 163): proceeding
// requires presenting a signature from that party.
function ecrecoverAssignedNames(body) {
  const names = new Set();
  if (!body) return names;
  const fromValue = (value, add) => {
    if (!value) return;
    walkExpression(value, (node) => {
      if (node.type === 'CallExpression' && callName(node) === 'ecrecover') add();
    });
  };
  walkExpression(body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (d && d.name) fromValue(d.initialValue, () => names.add(d.name));
      }
      return;
    }
    if (node.type === 'AssignmentExpression'
      && node.left && node.left.type === 'Identifier') {
      fromValue(node.right, () => names.add(node.left.name));
    }
  });
  return names;
}

// The internal functions of this contract (or a
// same-file base) that check the caller by VALUE: their
// body contains a `msg.sender == <x>` comparison, so
// their boolean result depends on the caller's identity
// (round 163 — Lido's `_isSenderAuthorized`, which
// returns `msg.sender == onBehalf ||
// isAuthorized[onBehalf][msg.sender]`, and GuardianSignals'
// twin of the same name). One level only, like the
// known-guarded set: a helper whose body merely calls
// another helper does not join. A helper whose body only
// contains `msg.sender != <x>` does NOT join — a
// not-equal helper used in a require would demand the
// caller NOT be that party, which is a deny-list, not an
// authorization.
function senderCheckHelperNames(parts) {
  const names = new Set();
  if (!parts) return names;
  for (const [name, fn] of parts.functions) {
    if (fn.kind !== 'function') continue;
    // Internal by visibility, or no visibility qualifier
    // (internal by the language default).
    if (fn.visibility && fn.visibility !== 'internal') continue;
    if (!fn.body) continue;
    if (containsSenderEquality(fn.body)) names.add(name);
  }
  return names;
}

// Collect the modifiers and functions of a contract plus
// its same-file bases (transitive, cycle-guarded; the
// contract's own definitions win). Same shape as
// effectiveStateVars, for the same reason: a modifier or
// auth helper inherited from a same-file base is visible
// to the analysis, one from another file is not
// (documented limitation, not a silent wrong answer).
function contractParts(contract, byName) {
  const modifiers = new Map();
  const functions = new Map();
  const seen = new Set();
  const queue = [contract];
  while (queue.length > 0) {
    const current = queue.shift();
    if (!current || seen.has(current.name)) continue;
    seen.add(current.name);
    for (const modifier of current.modifiers || []) {
      if (!modifiers.has(modifier.name)) modifiers.set(modifier.name, modifier);
    }
    for (const fn of current.functions || []) {
      if (!functions.has(fn.name)) functions.set(fn.name, fn);
    }
    for (const baseName of current.bases || []) {
      if (byName && byName.has(baseName)) queue.push(byName.get(baseName));
    }
  }
  return { modifiers, functions };
}

// The direct body guard: a require with a msg.sender
// equality or role call, or an if-revert on a sender
// inequality / negated role call. Returns the
// { guarded, via } pair (the `via` strings are pinned
// by round-109 tests), or null. This is the body half of
// hasAccessControl, factored out so the delegated-guard
// checks can reuse it without re-entering the modifier
// loop.
//
// The optional `opts` ({ senderHelpers, revertingHelpers })
// supplies the round-163 helper sets: `senderHelpers`
// are the bool-returning sender-check helpers resolved
// from the contract (see senderCheckHelperNames), and
// `revertingHelpers` the name-based reverting helpers
// (see REVERTING_AUTH_HELPERS_BY_NAME). Without `opts`
// both default to the name-based set only — the
// sender-helper rule needs a contract context, the
// name-based rule does not.
// Is this node exactly `tx.origin` — the origin
// address, never a guard target (a `msg.sender ==
// tx.origin` check only proves the caller is an EOA,
// not that they are authorized)?
function isTxOrigin(node) {
  return !!node && node.type === 'MemberExpression' && !node.computed
    && node.object && node.object.type === 'Identifier' && node.object.name === 'tx'
    && node.property && node.property.type === 'Identifier' && node.property.name === 'origin';
}

// Is this node a zero value — a numeric 0 literal, or
// `address(0)`?
function isZeroValue(node) {
  if (!node) return false;
  if (node.type === 'Literal' && (node.value === 0 || node.value === '0')) return true;
  return node.type === 'CallExpression' && node.callee && node.callee.type === 'Identifier'
    && node.callee.name === 'address' && (node.arguments || []).length === 1
    && node.arguments[0].type === 'Literal'
    && (node.arguments[0].value === 0 || node.arguments[0].value === '0');
}

// The root identifier name of an expression (`a` for
// `a.b.c`, `a[0]`, `a`), or null when the expression
// has no identifier root.
function rootIdentifierName(node) {
  let current = node;
  while (current) {
    if (current.type === 'Identifier') return current.name;
    if (current.type === 'MemberExpression') { current = current.object; continue; }
    return null;
  }
  return null;
}

// The locals in a body whose assignment mentions a
// parameter name (a local derived from caller input).
// Used by the branch-chain guard: a compared address
// that is a parameter, or a local assigned from one,
// is caller-chosen, so it cannot be a guard address.
function paramDerivedLocals(body, params) {
  const derived = new Set();
  if (!params || params.size === 0) return derived;
  const mentionsParam = (node) => {
    let found = false;
    walkExpression(node, (current) => {
      if (found) return;
      if (current.type === 'Identifier' && params.has(current.name)) found = true;
    });
    return found;
  };
  walkExpression(body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (d && d.name && d.initialValue && mentionsParam(d.initialValue)) derived.add(d.name);
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier' && mentionsParam(node.right)) {
      derived.add(node.left.name);
    }
  });
  return derived;
}

// Registry-lookup guard (round 181, pattern 30): a
// local loaded from a registry mapping keyed by
// `msg.sender`, then an `if (<local> == 0) revert`
// check, then the local used as a mapping key — the
// Agglayer `onSequenceBatches` shape (`rollupID =
// rollupAddressToID[msg.sender]; if (rollupID == 0)
// revert ...; ... _rollupIDToRollupData[rollupID]
// ...`). Only a caller with a non-zero registry entry
// proceeds, so the caller is registry-authorized. The
// lookup must be keyed by exactly `msg.sender` (a
// caller-chosen key would let the caller pick ANY
// entry); the zero-check must be `== 0` with the
// revert in the consequent (a `!= 0` revert gates the
// opposite way); and the local must be used as a
// computed index later in the body (the lookup is the
// authorization, not a balance check). Limit, pinned:
// a lookup local REASSIGNED between the lookup and
// the zero-check is not detected, so the check would
// run on a different value — no corpus finding
// carries that shape.
function registryLookupGuard(body) {
  if (!body) return null;
  const statements = body.body || [];
  for (let i = 0; i < statements.length; i += 1) {
    const statement = statements[i];
    let localName = null;
    if (statement.type === 'VariableDeclarationStatement') {
      for (const d of statement.declarations || []) {
        if (d && d.name && d.initialValue
          && d.initialValue.type === 'MemberExpression' && d.initialValue.computed
          && isMsgSender(d.initialValue.property)) {
          localName = d.name;
        }
      }
      if (!localName && statement.initialValue
        && statement.initialValue.type === 'MemberExpression' && statement.initialValue.computed
        && isMsgSender(statement.initialValue.property)) {
        const first = (statement.declarations || [])[0];
        localName = first ? first.name : null;
      }
    } else if (statement.type === 'ExpressionStatement'
      && statement.expression && statement.expression.type === 'AssignmentExpression'
      && statement.expression.operator === '='
      && statement.expression.left && statement.expression.left.type === 'Identifier'
      && statement.expression.right && statement.expression.right.type === 'MemberExpression'
      && statement.expression.right.computed
      && isMsgSender(statement.expression.right.property)) {
      localName = statement.expression.left.name;
    }
    if (!localName) continue;
    for (let j = i + 1; j < statements.length; j += 1) {
      const next = statements[j];
      if (next.type !== 'IfStatement') continue;
      const test = next.test;
      if (!test || test.type !== 'BinaryExpression' || test.operator !== '==') continue;
      const isLocalZero = (side, other) => side && side.type === 'Identifier'
        && side.name === localName && isZeroValue(other);
      if (!isLocalZero(test.left, test.right) && !isLocalZero(test.right, test.left)) continue;
      if (!containsRevertCall(next.consequent)) continue;
      let usedAsKey = false;
      walkExpression(body, (node) => {
        if (usedAsKey) return;
        if (node.type === 'MemberExpression' && node.computed
          && node.property && node.property.type === 'Identifier'
          && node.property.name === localName) {
          usedAsKey = true;
        }
      });
      if (!usedAsKey) continue;
      return { guarded: true, via: 'registry-lookup' };
    }
  }
  return null;
}

// Branch-chain guard (round 181, pattern 29): the
// body's FIRST statement is an if / else-if chain
// where every test is `msg.sender == <X>` and the
// final else reverts — the Agglayer GER
// `updateExitRoot` shape. Only a caller matching one
// of the listed addresses proceeds past the chain.
// X must be an immutable / constant / state address:
// a literal, a bare identifier, or a member access
// rooted at one — never `msg.sender` or `tx.origin`
// itself, never a parameter, and never a local derived
// from a parameter (the caller could pass their own
// address as the parameter and satisfy the check
// trivially). Limit, pinned: X could be a STATE
// variable written from a parameter earlier in the
// function — that shape is not detected, so such a
// chain would be wrongly accepted as a guard. No
// corpus finding carries it.
function branchChainGuard(body, opts) {
  if (!body) return null;
  const statements = body.body || [];
  if (statements.length === 0) return null;
  // The chain is the first EFFECTIVE statement: leading
  // variable declarations WITHOUT an initializer
  // (`bytes32 cacheLastRollupExitRoot;`) are inert — they
  // write no state, call nothing, and cannot branch — so
  // they do not break the guard. The real Agglayer GER
  // `updateExitRoot` shape has two such declarations
  // before the chain. A declaration WITH an initializer
  // is NOT skipped (its initializer could call out or
  // read state before the guard runs).
  let firstIdx = 0;
  while (firstIdx < statements.length) {
    const s = statements[firstIdx];
    if (s && s.type === 'VariableDeclarationStatement'
        && Array.isArray(s.declarations)
        && s.declarations.length > 0
        && !s.initialValue
        && s.declarations.every((d) => d && !d.initialValue)) {
      firstIdx++;
      continue;
    }
    break;
  }
  const first = statements[firstIdx];
  if (!first || first.type !== 'IfStatement') return null;
  const params = (opts && opts.params) || new Set();
  const derived = paramDerivedLocals(body, params);
  const isGuardAddress = (node) => {
    if (!node) return false;
    if (node.type === 'Literal') return true;
    if (node.type === 'Identifier') {
      return !params.has(node.name) && !derived.has(node.name);
    }
    if (node.type === 'MemberExpression' && !node.computed) {
      const root = rootIdentifierName(node);
      return !!root && !params.has(root) && !derived.has(root);
    }
    return false;
  };
  let current = first;
  while (current) {
    const test = current.test;
    if (!test || test.type !== 'BinaryExpression' || test.operator !== '==') return null;
    const senderSide = isMsgSender(test.left) ? test.left
      : (isMsgSender(test.right) ? test.right : null);
    if (!senderSide) return null;
    const other = senderSide === test.left ? test.right : test.left;
    if (isTxOrigin(other)) return null;
    if (!isGuardAddress(other)) return null;
    if (!current.alternate) return null;
    if (current.alternate.type === 'IfStatement') {
      current = current.alternate;
      continue;
    }
    if (!containsRevertCall(current.alternate)) return null;
    return { guarded: true, via: 'branch-chain' };
  }
  return null;
}

function directBodyGuard(body, opts) {
  if (!body) return null;
  const senderHelpers = (opts && opts.senderHelpers) || new Set();
  const recovered = ecrecoverAssignedNames(body);
  let guard = null;
  walkExpression(body, (node) => {
    if (guard) return;
    if (node.type !== 'CallExpression') return;
    if (!node.callee || node.callee.type !== 'Identifier' || node.callee.name !== 'require') return;
    const arg = (node.arguments || [])[0];
    if (!arg) return;
    if (containsSenderEquality(arg)) {
      guard = { guarded: true, via: 'require:msg.sender' };
      return;
    }
    walkExpression(arg, (inner) => {
      if (guard) return;
      if (inner.type !== 'CallExpression') return;
      const name = callName(inner);
      if (name && ROLE_CALLS.has(name) && mentionsSender(inner)) {
        guard = { guarded: true, via: `require:${name}` };
      }
    });
    if (guard) return;
    // A bool-returning sender-check helper, used
    // unnegated: `require(_isSenderAuthorized(x))`.
    // `require(!_isSenderAuthorized(x))` demands the
    // caller NOT pass the helper and is not a guard.
    if (senderHelpers.size > 0 && containsUnnegatedCall(arg, senderHelpers)) {
      let helperName = null;
      walkExpression(arg, (inner) => {
        if (helperName) return;
        if (inner.type === 'CallExpression') {
          const name = callName(inner);
          if (name && senderHelpers.has(name)) helperName = name;
        }
      });
      guard = { guarded: true, via: `require:${helperName}` };
      return;
    }
    // A signature authorization: the require equates a
    // local recovered via ecrecover(...) with an expected
    // address. A bare `!= address(0)` on the recovered
    // local does not count — it only proves the signature
    // is well-formed, not whose it is.
    if (recovered.size > 0) {
      walkExpression(arg, (inner) => {
        if (guard) return;
        if (inner.type !== 'BinaryExpression' || inner.operator !== '==') return;
        const isRecovered = (side) => !!side && side.type === 'Identifier' && recovered.has(side.name);
        if (isRecovered(inner.left) || isRecovered(inner.right)) {
          guard = { guarded: true, via: 'require:ecrecover-signature' };
        }
      });
    }
  });
  if (guard) return guard;
  // if (...) revert(...) guards. The test must prove the
  // caller lacks authorization — `msg.sender != <x>`, or
  // a negated role call `!isGovernor(msg.sender)` (round
  // 128). The negated-role-call shape is strict: the
  // revert must sit in the consequent — a revert in the
  // alternate would mean the ROLE HOLDER reverts, which
  // is backwards. (The pre-existing inequality shape
  // keeps its looser either-branch check, pinned by
  // round-109 tests; it is not tightened in this round.)
  let revertGuard = null;
  walkStatements([body], (statement) => {
    if (revertGuard) return;
    if (statement.type !== 'IfStatement') return;
    if (containsSenderInequality(statement.test)) {
      if (containsRevertCall(statement.consequent) || containsRevertCall(statement.alternate)) {
        revertGuard = { guarded: true, via: 'if-revert' };
      }
      return;
    }
    if (containsNegatedRoleCall(statement.test) && containsRevertCall(statement.consequent)) {
      revertGuard = { guarded: true, via: 'if-revert' };
      return;
    }
    // Negated sender-check helper, same shape as the
    // negated role call: `if (!_isSenderAuthorized(x))
    // revert ...` — proceeding requires passing the
    // helper (round 163).
    if (senderHelpers.size > 0 && containsNegatedCall(statement.test, senderHelpers)
      && containsRevertCall(statement.consequent)) {
      revertGuard = { guarded: true, via: 'if-revert' };
      return;
    }
    // Identity-registry conjunction (round 199): every
    // conjunct a negative registry check keyed by
    // msg.sender. Revert must sit in the consequent,
    // with no else branch.
    if (!statement.alternate && isIdentityRegistryConjunction(statement.test)
      && containsRevertCall(statement.consequent)) {
      revertGuard = { guarded: true, via: 'if-revert:identity-registry' };
    }
  });
  if (revertGuard) return revertGuard;
  // Registry-lookup guard (round 181, pattern 30)
  // and branch-chain guard (round 181, pattern 29):
  // both gate the whole body on who the caller is,
  // just in a shape the require / if-revert checks
  // above do not see. They run last so a plain guard
  // keeps its existing `via` string.
  const registry = registryLookupGuard(body);
  if (registry) return registry;
  const chain = branchChainGuard(body, opts);
  if (chain) return chain;
  return null;
}

// The name of a bare call to a known auth helper, or
// null. Only bare identifiers count: an internal auth
// helper is called as `_onlyGovernor()`, not through a
// receiver.
function authCallName(expression, authNames) {
  if (!expression || expression.type !== 'CallExpression') return null;
  const callee = expression.callee;
  if (callee && callee.type === 'Identifier' && authNames.has(callee.name)) return callee.name;
  return null;
}

// Is this statement guarded on every path by a call to a
// known auth helper? Returns the helper name, or null.
// Sequence semantics: any statement in a list that
// guards (an unconditional auth call, or an if/else
// whose BOTH branches guard) guards the list —
// statements execute in order, and a guard anywhere in
// the sequence dominates what follows it in the same
// sense the require rule is position-insensitive. An if
// WITHOUT an else does not guard (the else path skips
// the call), and a for/while body may run zero times, so
// neither counts; a do-while body runs at least once, so
// it does.
function statementGuardedByAuthCall(statement, authNames) {
  if (!statement || typeof statement !== 'object') return null;
  switch (statement.type) {
    case 'ExpressionStatement':
      return authCallName(statement.expression, authNames);
    case 'BlockStatement':
      return statementsGuardedByAuthCall(statement.body, authNames);
    case 'UncheckedBlock':
      return statementsGuardedByAuthCall(statement.body ? statement.body.body : [], authNames);
    case 'IfStatement': {
      if (!statement.alternate) return null;
      const thenName = statementGuardedByAuthCall(statement.consequent, authNames);
      if (!thenName) return null;
      const elseName = statementGuardedByAuthCall(statement.alternate, authNames);
      if (!elseName) return null;
      return thenName;
    }
    case 'DoWhileStatement':
      return statementGuardedByAuthCall(statement.body, authNames);
    default:
      return null;
  }
}

function statementsGuardedByAuthCall(statements, authNames) {
  for (const statement of statements || []) {
    const found = statementGuardedByAuthCall(statement, authNames);
    if (found) return found;
  }
  return null;
}

// Does this body call a known-guarded internal auth
// helper on every path? A "known-guarded" helper is an
// internal function in the same contract (or same-file
// base) whose own body is directly guarded — ONE level
// only, so the resolution is acyclic: a helper guarded
// merely by calling another helper does not join the
// set. External/public functions are entry points, not
// auth helpers. Returns the `via` string, or null.
//
// The `opts` reverting-helper set (round 163) joins the
// set by NAME only when no visible definition exists — a
// helper defined in this contract (or a same-file base)
// is judged by its body, never by its name. A
// bool-returning sender-check helper never joins: a bare
// call discards its return value and guards nothing.
function bodyAuthCallGuard(body, parts, opts) {
  if (!body) return null;
  const authNames = new Set();
  for (const [name, fn] of parts.functions) {
    if (fn.kind !== 'function') continue;
    // Internal by visibility, or no visibility qualifier
    // (internal by the language default).
    if (fn.visibility && fn.visibility !== 'internal') continue;
    if (!fn.body) continue;
    if (directBodyGuard(fn.body, opts)) authNames.add(name);
  }
  const reverting = (opts && opts.revertingHelpers) || REVERTING_AUTH_HELPERS_BY_NAME;
  for (const name of reverting) {
    if (!parts.functions.has(name)) authNames.add(name);
  }
  if (authNames.size === 0) return null;
  const name = statementsGuardedByAuthCall(body.body, authNames);
  return name ? `auth-call:${name}` : null;
}

// Does this modifier guard its carrier? The modifier
// definition must be in the contract (or a same-file
// base) and its body must be directly guarded, or call a
// known-guarded internal auth helper on every path.
// Returns the `via` string, or null.
function delegatedModifierGuard(modifierName, parts, opts) {
  const definition = parts.modifiers.get(modifierName);
  if (!definition || !definition.body) return null;
  if (directBodyGuard(definition.body, opts)) return `modifier:${modifierName} (delegated)`;
  if (bodyAuthCallGuard(definition.body, parts, opts)) return `modifier:${modifierName} (delegated)`;
  return null;
}

// Is this function guarded by access control? Returns
// { guarded: boolean, via: string|null } — `via` names
// the guard that was found, so a finding can say what it
// looked for and a test can pin which guard matched.
// The check is syntactic: a modifier from the allow-list,
// a modifier whose own body is guarded (round 128 —
// delegation, e.g. `onlyGovernor` calling
// `_onlyGovernor()`), a require with a msg.sender
// equality (or a role call mentioning msg.sender), an
// if-revert guard on msg.sender inequality or on a
// negated role call (round 128), a require of a
// bool-returning sender-check helper or an if-revert on
// its negation (round 163), a require that equates an
// ecrecover-recovered address with an expected address
// (round 163), or a call to a known-guarded internal auth
// helper on every path in the body (round 128). It does
// NOT prove the guard is sufficient — a require on the
// wrong address still counts; the detector is a candidate
// generator, and the human reviewer judges sufficiency.
//
// The optional `context` ({ contract, byName }) supplies
// the modifier and internal-function definitions the
// delegation checks need; without it those checks are
// skipped and the behavior is exactly the pre-round-128
// one.
function hasAccessControl(fn, context) {
  for (const modifier of fn.modifiers || []) {
    if (ACCESS_MODIFIERS.has(modifier)) {
      return { guarded: true, via: `modifier:${modifier}` };
    }
  }
  let parts = null;
  let opts = null;
  if (context && context.contract) {
    parts = contractParts(context.contract, context.byName);
    // Round 163 (G-12): the sender-check helpers
    // resolved from the contract's own (same-file)
    // definitions, plus the name-based reverting
    // helpers. Both travel into the direct and delegated
    // checks below.
    opts = {
      senderHelpers: senderCheckHelperNames(parts),
      revertingHelpers: REVERTING_AUTH_HELPERS_BY_NAME,
      // Round 181 (pattern 29): the branch-chain
      // guard must know the entry's parameters, so a
      // compared address that is one of them (or a
      // local derived from one) is not mistaken for
      // an immutable guard address.
      params: new Set((fn.params || []).map((p) => p.name).filter(Boolean)),
    };
    for (const modifier of fn.modifiers || []) {
      const via = delegatedModifierGuard(modifier, parts, opts);
      if (via) return { guarded: true, via };
    }
  }
  if (!fn.body) return { guarded: false, via: null };
  // Round 181 (pattern 29): the branch-chain guard
  // needs the function's parameters even when there is
  // no contract context (the direct check runs before
  // any contract-dependent check).
  if (!opts) {
    opts = {
      params: new Set((fn.params || []).map((p) => p.name).filter(Boolean)),
    };
  }
  const direct = directBodyGuard(fn.body, opts);
  if (direct) return direct;
  if (parts) {
    const via = bodyAuthCallGuard(fn.body, parts, opts);
    if (via) return { guarded: true, via };
  }
  return { guarded: false, via: null };
}

// --- state variables -----------------------------------------------------

// Collect the effective state variables of a contract:
// its own declarations plus those of its bases declared
// in the same file (transitive, cycle-guarded). A base
// from another file is not resolved — the caller still
// analyzes the contract with its own variables (a miss
// on an inherited write is a documented limitation, not
// a silent wrong answer about what it did see). Same
// rule as the reentrancy detector.
//
// Round 190 (F-01): with a fileIndex (and the file the
// contract lives in), bases in other files resolve
// through the real import graph (`getBaseContract`),
// so an inherited entry's state variables are complete
// across files. Without an index the behavior is
// exactly the round-128 one: same-file bases only.
function effectiveStateVars(contract, byName, fileIndex, file) {
  const vars = new Set();
  const seen = new Set();
  const queue = [{ node: contract, file: typeof file === 'string' ? file : '' }];
  while (queue.length > 0) {
    const current = queue.shift();
    if (!current || !current.node) continue;
    const key = `${current.file}::${current.node.name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    for (const stateVar of current.node.stateVars || []) vars.add(stateVar.name);
    for (const baseName of current.node.bases || []) {
      if (byName.has(baseName)) {
        queue.push({ node: byName.get(baseName), file: current.file });
      } else if (fileIndex && typeof fileIndex.getBaseContract === 'function') {
        const base = fileIndex.getBaseContract(baseName, current.file || file);
        if (base) {
          queue.push({
            node: {
              name: base.contractName,
              stateVars: base.stateVarNodes || [],
              bases: base.bases || [],
            },
            file: base.file || '',
          });
        }
      }
    }
  }
  return vars;
}

// The effective state-variable TYPES of a contract
// (round 190, F-01): the same transitive walk as
// effectiveStateVars, returning Map(name -> typeText)
// instead of a name set. The value-flow trace needs
// the types to resolve `using for` library calls on
// inherited state variables (e.g. `_book` in
// ExitBookBase, inherited by Erc4626ExitBook). A
// first declaration wins on a name collision (a
// shadowing state variable in a derived contract).
// Without an index, same-file bases only — the same
// scope as effectiveStateVars.
function effectiveStateVarTypes(contract, byName, fileIndex, file) {
  const types = new Map();
  const seen = new Set();
  const queue = [{ node: contract, file: typeof file === 'string' ? file : '' }];
  while (queue.length > 0) {
    const current = queue.shift();
    if (!current || !current.node) continue;
    const key = `${current.file}::${current.node.name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    for (const stateVar of current.node.stateVars || []) {
      if (stateVar && stateVar.name && !types.has(stateVar.name)) {
        types.set(stateVar.name, stateVar.typeText || '');
      }
    }
    for (const baseName of current.node.bases || []) {
      if (byName.has(baseName)) {
        queue.push({ node: byName.get(baseName), file: current.file });
      } else if (fileIndex && typeof fileIndex.getBaseContract === 'function') {
        const base = fileIndex.getBaseContract(baseName, current.file || file);
        if (base) {
          queue.push({
            node: {
              name: base.contractName,
              stateVars: base.stateVarNodes || [],
              bases: base.bases || [],
            },
            file: base.file || '',
          });
        }
      }
    }
  }
  return types;
}

// --- expression rendering --------------------------------------------------

// Render an expression as short readable text for a finding's
// evidence (`amount / total`, `msg.sender.call`, `keccak256(...)`).
// Evidence only — the text is never re-parsed, so a nested
// binary expression is parenthesized to stay unambiguous
// (`(amount / total) * price`, not `amount / total * price`).
// Argument contents are elided as `(...)`: a literal inside
// an argument never lands in a finding. Anything the
// renderer does not know is its node type, never a crash.
function renderExpression(node) {
  if (!node || typeof node !== 'object') return '<unknown>';
  switch (node.type) {
    case 'Identifier':
      return node.name;
    case 'Literal':
      // A unit-scaled literal renders WITH its unit (round
      // 200): `1 ether` is 1e18, and evidence that read
      // `x / 1` for `x / 1 ether` misdescribed the division
      // (the SSV rounding false positives).
      return node.unit ? `${String(node.value)} ${node.unit}` : String(node.value);
    case 'MemberExpression': {
      const object = renderExpression(node.object);
      if (node.computed) return `${object}[...]`;
      return `${object}.${node.property && node.property.name ? node.property.name : '?'}`;
    }
    case 'CallExpression':
      return `${renderExpression(node.callee)}(...)`;
    case 'NewExpression':
      return `new ${node.callee}(...)`;
    case 'BinaryExpression': {
      const left = node.left && node.left.type === 'BinaryExpression'
        ? `(${renderExpression(node.left)})` : renderExpression(node.left);
      const right = node.right && node.right.type === 'BinaryExpression'
        ? `(${renderExpression(node.right)})` : renderExpression(node.right);
      return `${left} ${node.operator} ${right}`;
    }
    case 'AssignmentExpression': {
      const right = node.right && node.right.type === 'BinaryExpression'
        ? `(${renderExpression(node.right)})` : renderExpression(node.right);
      return `${renderExpression(node.left)} ${node.operator} ${right}`;
    }
    case 'UnaryExpression':
      return `${node.operator}${renderExpression(node.argument)}`;
    case 'UpdateExpression':
      return node.prefix
        ? `${node.operator}${renderExpression(node.argument)}`
        : `${renderExpression(node.argument)}${node.operator}`;
    case 'ConditionalExpression':
      return `${renderExpression(node.test)} ? ${renderExpression(node.consequent)} : ${renderExpression(node.alternate)}`;
    case 'TupleExpression':
      return `(${(node.elements || []).map((e) => (e ? renderExpression(e) : '')).join(', ')})`;
    default:
      return node.type;
  }
}

module.exports = {
  ACCESS_MODIFIERS,
  ROLE_CALLS,
  REVERTING_AUTH_HELPERS_BY_NAME,
  walkExpression,
  walkStatements,
  isMsgSender,
  callName,
  containsSenderEquality,
  containsSenderInequality,
  mentionsSender,
  containsRevertCall,
  hasAccessControl,
  effectiveStateVars,
  effectiveStateVarTypes,
  renderExpression,
};
