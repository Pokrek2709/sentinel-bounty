# Changelog archive part 3 (verbatim)

Detail file for `CHANGELOG.md`, moved verbatim in round 380 (2026-12-21) restructuring on top of r378. Entries are round snapshots; current state in `CHANGELOG.md` / `SKILL.md` wins on any conflict. Range: Round 114: tainted-prototype-pollution detector on the shared taint engine (2026-11-29) … Round 99: CI hardening + regression (2026-11-28).

### Round 114: tainted-prototype-pollution detector on the shared taint engine (2026-11-29)

- One JavaScript detector on the shared taint engine (round
  113's §17 "next step"), the last JavaScript class on the
  approved map before the language rounds (Python, PHP):
  - `tainted-prototype-pollution` (twenty-eighth real
    detector, thirteenth parser-based detector): an
    attacker-controlled object or key reaching an unsafe
    property-writing sink (CWE-1321 Improperly Controlled
    Modification of Object Prototype Attributes, severity
    high), one finding per sink site. Sinks:
    `Object.assign` (every source from index 1),
    `_.merge` / `_.defaultsDeep` (every source from index
    1), `_.set` (the path, index 1), `$.extend` (every
    source from index 2), `merge` / `merge.all`
    (deepmerge), dynamic-key assignment (`obj[key] =
    value`, kind `tainted-key-assign`), dangerous-key-
    chain assignment (kind `dangerous-key-assign`:
    `__proto__` anywhere, a consecutive `constructor` →
    `prototype` pair, or the root `Object.prototype` — a
    lone leaf `constructor` / `prototype` is clean), and
    tainted object spread (`{ ...tainted }`, kind
    `tainted-spread`, conservative: a spread copies
    `__proto__` as an own property, it does not change
    the new object's prototype). A static safe key, a
    null-prototype target (`Object.create(null)`, not
    for `$.extend`), a same-function key filter, and
    `Object.freeze` on the prototype are clean.
    Import resolution applies (lodash → `_`, jquery →
    `$`, deepmerge → bare sink `merge`). Not modeled:
    key-path splitting and loop assignment, a key filter
    in a helper function, a literal dangerous key stored
    in a variable, deep-merge depth, a bare destructured
    `set` call (parser keyword — the record is skipped,
    like `get` since round 101).
- Shared engine, extended four times (the third round to
  extend it, after rounds 104 and 113): a per-sink
  `argIndexFrom` (judge every argument from that index
  onward — multi-source merge sinks), a per-detector
  `flagAssignmentKeys` (tainted computed-key assignment
  and dangerous-key-chain assignment as new finding
  kinds), a per-detector `flagTaintedSpread` (tainted
  object spread as a new finding kind), and a per-sink
  `nullProtoTargetSafe` with null-prototype binding
  tracking (target tracking through identifiers, copies,
  and branch joins). `renderMember` now renders a
  computed key that is itself a member expression
  (`o[d.key]`) instead of collapsing to the fallback.
  All extensions are additive: detectors that declare
  none of them behave exactly as before.
- Engine change — alias check runs before the bare-sink
  check, overturning the round-105 collision rule: a
  destructured alias whose name collides with a bare
  sink name (`const { merge } = _`, `const { request }
  = http`) is now judged as the ALIAS, not as the bare
  sink. The old rule misattributed the sink and
  suppressed the alias finding for clean arguments;
  the prototype-pollution detector made the overturn
  necessary (its lodash shape must resolve to
  `_.merge`). The SSRF colliding case now reports sink
  `http.request`, kind `aliased-call`, with any
  argument; the pinned tests and the three docs that
  stated the old rule were updated in the same round.
- Tests: 1815 total (1810 pass, 0 fail, 5 skip) — 50 new
  tests (`tests/tainted-prototype-pollution.test.js`
  (27), battery entry in
  `tests/inter-procedural-taint.test.js` (22), the
  bare-`set` keyword pin and lodash/jquery/deepmerge
  cases in `tests/import-resolution.test.js`, the
  colliding-alias updates in `tests/tainted-ssrf.test.js`
  and `tests/import-resolution.test.js`);
  verify-install 11/11.

### Round 113: tainted-XXE and ReDoS detectors on the shared taint engine (2026-11-29)

- Two JavaScript detectors on the shared taint engine (round
  112's §16 "next step"), the return to JavaScript after the
  Solidity set closed in round 112 — the first JavaScript
  classes since round 107:
  - `tainted-xxe` (twenty-sixth real detector, eleventh
    parser-based detector): a tainted XML string reaching
    an XML parser that resolves entities (CWE-611 Improper
    Limitation of XML External Entity Reference, severity
    high), one finding per sink call site. Sinks:
    `libxmljs.parseXml` / `libxmljs.parseXmlString` (gated
    on a `noent: true` options literal — the library
    default does not substitute entities), xmldom
    `parseFromString`, xml2js `parseString` /
    `parseStringPromise`, sax `parser.write`. Only the
    first argument (the XML string) is judged. `JSON.parse`
    is not a sink; a bare `parseXml` is not a sink; a
    three-part call is not resolved. xmldom / xml2js
    findings need version-specific verification (they
    expand internal entities by default; external-entity
    fetching depends on the version).
  - `tainted-redos` (twenty-seventh real detector, twelfth
    parser-based detector): a tainted regex pattern
    reaching regex construction or use (CWE-1333 Regular
    Expression Denial of Service, severity medium —
    availability only), one finding per sink call site.
    Sinks: bare `RegExp` (`RegExp(tainted)` and `new
    RegExp(tainted)`), and the method sinks `match` /
    `search` / `replace` / `split` (first argument
    judged). `match` / `search` coerce a string argument
    to a RegExp; `replace` / `split` match a string
    literally, so only a tainted RegExp object is a vector
    there (pinned, `potential`). `regex.test` / `regex.exec`
    are not sinks (the danger lives in the receiver
    pattern); `matchAll` is out of scope. There is NO
    regex-complexity analysis — a tainted pattern is
    flagged because the attacker controls it, not because
    it is proven catastrophic; a clean pattern is never
    flagged, however catastrophic it looks.
- Shared engine, extended twice (the second round to extend
  it, after round 104): a config-driven `dangerousOptions`
  gate on a sink entry (the finding fires only when the
  named argument is an object literal carrying one of the
  named properties with a strictly equal literal value —
  used only by the libxmljs pair), and `new` expressions
  sink-checked like calls (`new RegExp(tainted)` flags
  exactly like `RegExp(tainted)`). Both extensions are
  additive: detectors that declare neither behave exactly
  as before. The subset parser's `new` target grammar is
  fixed too: `new RegExp(d)` used to mis-parse as `new
  (RegExp(d))` with empty arguments (`parsePostfix` now
  takes `allowCalls`; the `new` case parses its callee
  with calls disallowed).
- Tests: 1765 total (1760 pass, 0 fail, 5 skip) — 86 new
  tests (`tests/tainted-xxe.test.js`,
  `tests/tainted-redos.test.js`, battery entries in
  `tests/inter-procedural-taint.test.js`, libxmljs cases
  in `tests/import-resolution.test.js`);
  verify-install 11/11.

### Round 112: Solidity unchecked-external-calls and cross-function-reentrancy detectors (2026-11-29)

- Two Solidity detectors on the same subset parser (round
  111's §15 "next step"), the last two Solidity classes
  on the map before the round returns to JavaScript
  (round 113: XXE + ReDoS). No parser growth — no new
  node types, no new fields:
  - `solidity-unchecked-call` (twenty-fourth real
    detector, ninth Solidity detector): a low-level call
    (`.call` / `.delegatecall` / `.staticcall` /
    `.send`) whose return value is never checked in the
    same function or modifier body (CWE-252 Unchecked
    Return Value, severity high — not CWE-841, because
    nothing is checked at all rather than ordered
    wrongly), one finding per unchecked call site. A
    check is direct (require / assert / if / while /
    do-while / for-test / return) or assigned-then-checked
    (name-based, anywhere later in the same body). A
    tuple declaration binds only its first NAMED element
    (the bool of `.call`'s `(bool, bytes)` return), so
    checking only the bytes does not check the call.
    `.transfer` is not a sink (it reverts on failure);
    an unchecked ERC20 `transfer` is a separate class,
    pinned out of scope.
  - `solidity-cross-function-reentrancy` (twenty-fifth
    real detector, tenth Solidity detector): the first
    detector that analyzes ACROSS functions — function A
    (external / public) performs an external call
    (`.call` / `.transfer` / `.send`) and then READS a
    state variable, while a different external / public
    function B of the same contract WRITES it (CWE-841
    Improper Enforcement of Behavioral Workflow,
    severity high — the same CWE as single-function
    reentrancy, because the ordering assumption is broken
    by the interleaving), one finding per (call site,
    variable, writing function) triple. The read rule is
    position-based (a read after the sink, not inside
    its subtree), so a read inside a branch after the
    call counts. The guard rule is `A guarded AND B
    guarded` — one `nonReentrant` alone is not enough,
    analyzed not assumed, both one-sided cases pinned
    as findings. Same-file base contracts count. A write
    after the call in the same function is single-function
    reentrancy territory, not this detector's;
    `delegatecall` and `this.` calls are not sinks;
    locals and parameters shadowing a state variable are
    not reads of it.
- Shared this round, not duplicated: nothing new — both
  detectors reuse `walkExpression` / `renderExpression`
  in `sol-guards.js` and the §15 tuple-declaration
  reading (plain vs statement-level initial value).
  All 53 new tests passed on the first run.
- Tests: 1679 total (1674 pass, 0 fail, 5 skip) — 53 new
  tests (`tests/solidity-unchecked-call.test.js`,
  `tests/solidity-cross-function-reentrancy.test.js`);
  verify-install 11/11.

### Round 111: Solidity oracle-dependence and signature-replay detectors (2026-11-29)

- Two Solidity detectors on the same subset parser (round
  110's §14 "next step"), each with its own CWE — the
  Solidity detectors keep diverging in CWE, because the
  flaws are different kinds:
  - `solidity-oracle-dependence` (twenty-second real
    detector, seventh Solidity detector): a single-source
    price (`getReserves`, `getAmountsOut` /
    `getAmountsIn`, `latestAnswer` / `latestRoundData`)
    used in arithmetic with no TWAP, median, or staleness
    check in the same function (CWE-829 Inclusion of
    Functionality from Untrusted Control Sphere, severity
    high — not CWE-20, which is too generic to say
    anything about trusting the source), one finding per
    price-call site. A TWAP / median call or a staleness
    check on `updatedAt` in the same function is clean; a
    price used only for display, only returned, or only
    in a comparison is clean.
  - `solidity-signature-replay` (twenty-third real
    detector, eighth Solidity detector): a compared
    `ecrecover` authorization whose signed message
    carries no nonce, no deadline, and no EIP-712 domain
    separator (CWE-294 Authentication Bypass by
    Capture-replay, severity high — not CWE-347, because
    the signature IS verified correctly and what is
    missing is the message's uniqueness), one finding per
    ecrecover site, in function and modifier bodies. ANY
    ONE of a nonce, a deadline, or an EIP-712 binding in
    the same body is clean; an uncompared ecrecover is
    out of scope.
- Shared this round, not duplicated: the name-based
  assignment tracking both detectors use — and the parser
  fact it exposed (a plain declaration's initial value
  lives on the declarator, a tuple declaration's at
  statement level; both shapes are read now). The first
  test run caught the plain-declaration shape being
  missed; the fix is pinned by the two "through a
  variable" tests.

### Round 110: Solidity rounding, tx.origin and weak-randomness detectors (2026-11-29)

- Three Solidity detectors on the same subset parser (round
  109's §13 "next step") — the first round where the
  Solidity detectors diverge in CWE, because the flaws are
  different kinds:
  - `solidity-rounding` (nineteenth real detector, fourth
    Solidity detector): a `*` whose operand is directly a
    `/` — division before multiplication, the division
    truncates before the multiplication runs (CWE-682
    Incorrect Calculation, severity medium), one finding
    per multiplication site. Multiply-first-divide-last
    (`x * y / z`) and bare division are clean.
  - `solidity-tx-origin` (twentieth real detector, fifth
    Solidity detector): a `==` / `!=` comparison whose
    subtree contains `tx.origin`, in a function or modifier
    body (CWE-862 — the check validates the transaction
    originator, not the immediate caller — not CWE-477,
    because tx.origin is not an obsolete function; CWE-863
    is the closest sibling and is documented as
    considered), one finding per comparison site,
    outermost only. This closes the pin round 109 left
    behind: a function guarded only by tx.origin is
    flagged by both detectors — complementary, not
    duplicate.
  - `solidity-weak-randomness` (twenty-first real detector,
    sixth Solidity detector): block entropy
    (`block.timestamp`, `block.number`, `blockhash(...)`,
    `block.difficulty` / `block.prevrandao`,
    `block.coinbase`) inside a hash call (`keccak256` /
    `sha256` / `sha3`), as a modulo operand, or as a
    seed-named initializer (CWE-338 Use of
    Cryptographically Weak PRNG, severity medium; CWE-337
    is the closest sibling and is documented as
    considered), one finding per entropy-source site.
    Block data in a deadline check, deadline arithmetic,
    or a log is clean — the context restriction is the
    whole point.
- Shared this round, not duplicated: `renderExpression`
  in `src/detection/sol-guards.js` (new) — the evidence
  renderer all three detectors use (nested binary
  children parenthesized, call arguments elided as
  `(...)`, so a literal inside an argument never lands in
  a finding).
- The parser grows one small additive piece:
  ContractDefinition nodes now keep their `modifiers`
  (ModifierDefinition nodes with name, params, and body).
  Before this round modifiers were parsed and discarded —
  a contract whose only tx.origin check sat in a modifier
  was invisible to every detector.
- Pinned exclusions (tested): rounding — division and
  multiplication in separate statements (needs data flow),
  division inside a call argument of a multiplied value,
  division before exponentiation, modifier bodies;
  tx.origin — tx.origin as a plain value (assigned,
  logged, passed as an argument) is clean, while
  `require(tx.origin != address(0))` IS flagged (a
  null-check the detector cannot tell from an
  authorization check, false positive by design);
  weak randomness — a seed variable used later is not
  traced (no data flow), `block.gaslimit` is not a
  source, modifier bodies are not scanned, a `blockhash`
  call's arguments are not scanned for further sources
  (the argument is a block selector, not entropy).
- Tests: 1593 total (1588 pass, 0 fail, 5 skip) — 66 new
  tests (`tests/solidity-rounding.test.js`,
  `tests/solidity-tx-origin.test.js`,
  `tests/solidity-weak-randomness.test.js`,
  `tests/sol-parser.test.js`,
  `tests/sol-guards.test.js`); verify-install 11/11.
- Docs: three new docs
  (`docs/detection-solidity-rounding-v1.md`,
  `docs/detection-solidity-tx-origin-v1.md`,
  `docs/detection-solidity-weak-randomness-v1.md`); §14
  addendum in `docs/parser-taint-scope-v1.md`;
  `docs/solidity-parser-v1.md` (modifiers),
  `SKILL.md` (both copies, byte-identical) and
  `docs/README.md` updated. Phase movement: F5 stays
  100% (three more Solidity classes on the same parser;
  the remaining Solidity limits are per-detector scope,
  not a phase gap).

### Round 109: Solidity access-control and unprotected-initializer detectors (2026-11-29)

- Two Solidity access-control detectors on the same subset
  parser (round 108's §12 "next step"), both CWE-862
  (Missing Authorization — the absence of a check, not a
  wrong one; CWE-284 is the broader parent and stays out
  of scope until a detector judges a check that exists),
  severity high, one finding per function, confidence
  `potential`:
  - `solidity-access-control` (seventeenth real detector,
    second Solidity detector): an external/public function
    that performs a sensitive operation — a state write, a
    fund-moving call (`.call` / `.transfer` / `.send` on
    any receiver), a `selfdestruct`, or a `.delegatecall`
    — with no access control at all, flagged on the
    earliest operation in source order. A function that is
    public by design (deposit, vote, claim) is still
    flagged — the detector cannot tell intent, and the
    finding is a candidate for manual review.
  - `solidity-unprotected-initializer` (eighteenth real
    detector, third Solidity detector): an external/public
    `initialize()` with neither the `initializer` /
    `reinitializer` modifier nor any access control.
    Either protection alone is enough to stay silent.
- The guard rule is shared, not duplicated
  (`src/detection/sol-guards.js`, new): `hasAccessControl`
  — an allow-list of access-control modifiers
  (`onlyOwner`, `onlyRole`, ...), `require(msg.sender ==
  ...)` or a role call (`hasRole` / `isAdmin` /
  `isAuthorized` / `isWhitelisted`) mentioning
  `msg.sender`, `if (msg.sender != ...) revert(...)` —
  plus `effectiveStateVars` (own + same-file bases,
  transitive, cycle-guarded). The reentrancy detector
  keeps its own copies (it predates this module); it was
  not refactored. Both detectors are separate analyses
  over the Solidity AST, NOT reuses of the JavaScript
  taint engine; their envelopes are their own functions
  following `createTaintDetector`'s pattern, sharing only
  the language-neutral pieces (`findingIdFor`, the caps,
  `normalizeRawFinding`).
- The parser grows two small additive pieces:
  FunctionDefinition nodes now record `visibility`
  (`external` / `public` / `internal` / `private`, null
  when unqualified — internal by the language default),
  and `revert` statements now parse (`revert
  NotOwner();`, `revert("reason");`, `revert();`) as
  RevertStatement nodes — the if-revert guard the
  detectors recognize is now actually parseable (before
  this round `revert` was a reserved word with no
  statement form, so the guard could never fire through
  the parser).
- Pinned exclusions (tested): `require(tx.origin == ...)`
  is NOT a guard (round 110 territory); `assert`,
  `nonReentrant`, `whenNotPaused`, and `onlyInitializing`
  are NOT guards; a guard placed after the sensitive
  operation still counts (no control-flow / reachability
  proof); cross-function access control and `this.` calls
  are not modeled; a base from another file is not
  resolved; the initializer detector does not verify the
  contract is actually upgradeable.
- Tests: 1527 total (1522 pass, 0 fail, 5 skip) — 65 new
  tests (`tests/sol-parser.test.js`,
  `tests/sol-guards.test.js`,
  `tests/solidity-access-control.test.js`,
  `tests/solidity-unprotected-initializer.test.js`);
  verify-install 11/11.
- Docs: two new docs
  (`docs/detection-solidity-access-control-v1.md`,
  `docs/detection-solidity-unprotected-initializer-v1.md`);
  §13 addendum in `docs/parser-taint-scope-v1.md`;
  `docs/solidity-parser-v1.md` (visibility + revert),
  `SKILL.md` (both copies, byte-identical) and
  `docs/README.md` updated. Phase movement: F5 stays
  100% (two more Solidity classes on the same parser;
  the remaining Solidity limits are per-detector scope,
  not a phase gap).

### Round 108: Solidity subset parser + reentrancy detector (2026-11-29)

- The second language lands: a hand-written stdlib-only
  Solidity subset parser (`src/detection/sol-parser.js`,
  tokenizer + recursive-descent, modeled on the
  JavaScript subset parser) covering contracts (with
  inheritance lists), state variables (including
  `mapping`), functions (constructor / receive /
  fallback), modifiers, and the statements and
  expressions reentrancy detection needs (including
  call options `{value: ...}`, tuple declarations, and
  `msg.sender` / `msg.value` / `block.timestamp` /
  `tx.origin`). Unsupported syntax (inline assembly,
  try/catch, struct-constructor arguments) fails with a
  named `SolParseError`, never silently skipped.
  `@solidity-parser/parser` was evaluated (MIT,
  community-standard grammar) and NOT adopted — no
  vendoring story exists yet; it remains the documented
  upgrade path if the detector set outgrows the subset
  grammar.
- First Solidity detector: `solidity-reentrancy`
  (CWE-841, SWC-107, severity high — the
  behavioral-workflow CWE, not the broader
  race-condition CWE-362), a separate segment-based
  analysis over the Solidity AST, NOT a reuse of the
  JavaScript taint engine (which is JavaScript-specific).
  It flags a function that performs an external call
  (`.call` / `.transfer` / `.send` on any receiver)
  and then writes state, one finding per call site,
  branch-sensitive (branch events never leak out of the
  branch; return / revert / break / continue end a
  segment), with local/parameter shadowing and same-file
  inherited state variables. `nonReentrant` guards,
  constructors, and write-before-call
  (checks-effects-interactions) are clean. Its envelope
  is its own function following `createTaintDetector`'s
  pattern (that factory's `scanRecord` parses
  JavaScript); shared code is limited to the
  language-neutral pieces (`findingIdFor`, the caps,
  `normalizeRawFinding`). A record whose `language` is
  present but not Solidity is refused; an unparseable
  record is counted in `skipped`.
- Pinned exclusions (tested): `delegatecall` /
  `staticcall` are not sinks this round; cross-function
  reentrancy, storage-reference aliasing, cross-iteration
  writes, and `this.` calls are not modeled; base
  contracts from another file are not resolved.
- Tests: 1462 total (1457 pass, 0 fail, 5 skip) —
  41 new tests (`tests/sol-parser.test.js`,
  `tests/solidity-reentrancy.test.js`); verify-install
  11/11.
- Docs: two new docs
  (`docs/solidity-parser-v1.md`,
  `docs/detection-solidity-reentrancy-v1.md`); §12
  addendum in `docs/parser-taint-scope-v1.md`;
  `SKILL.md` (both copies, byte-identical) and
  `docs/README.md` updated. Phase movement: F5 ~99% →
  100% — the last F5 gap (the second-language parser)
  is closed; the remaining Solidity limits are
  per-detector scope, not a phase gap.

### Round 107: tainted-LDAP, XPath and open-redirect detectors on the shared taint engine (2026-11-29)

- Three parser-based detectors on the shared taint engine
  (`src/detection/taint-engine.js`), all thin wrappers
  with no engine change (round 104's config tables
  already cover them): `tainted-ldap` (CWE-90,
  severity high — LDAP search sink `client.search`,
  judging its SECOND argument, the filter / options,
  because ldapjs takes `(base, options, callback)` and
  the filter lives in `options`, either as a string or
  as an object whose properties' taint joins; a tainted
  search base is not judged — DN injection is a
  different shape); `tainted-xpath` (CWE-643, severity
  high — XPath evaluation sinks `xpath.select` /
  `select1` / `evaluate` and `document.evaluate`,
  first argument, the expression, judged; a tainted
  context node is not judged); `tainted-open-redirect`
  (CWE-601, severity high — HTTP redirect sinks
  `res.redirect` / `response.redirect` /
  `reply.redirect` / `ctx.redirect`, first argument,
  the URL, judged; a tainted URL in second position of
  the two-argument form is not judged). Each reports a
  sink call only when the judged argument is tainted or
  the call is reached through an alias, and a direct
  sink call with a clean judged argument is not
  reported (the regex detector already flags it).
- Import tables (round 106 mechanism): LDAP `ldapjs` /
  `ldapts` → root `client`; XPath `xpath` → root
  `xpath`; open redirect carries no table — `res` /
  `response` / `reply` / `ctx` are request-handler
  parameters, not modules.
- Pinned exclusions (tested): LDAP — a tainted base DN,
  a single-argument call, `client.bind` / `add` /
  `modify` / `del`, a bare `search(...)`, a three-part
  call, an unknown module, a relative path; XPath — a
  tainted context node, a bare `select(...)` /
  `evaluate(...)`, `document.querySelector` (CSS, not
  XPath), `xpath.parse` (parses, does not evaluate), a
  three-part call; open redirect — a tainted URL in
  second position of `res.redirect(status, url)`, a
  bare `redirect(...)`, `res.render` (a view name), a
  `window.location` assignment, a three-part call. LDAP
  filter escaping (RFC 4515) and URL allow-list checks
  are NOT modeled as sanitizers.
- Tests: 1421 total (1416 pass, 0 fail, 5 skip) —
  58 new tests across three detector test files
  (`tests/tainted-ldap.test.js`, `tests/tainted-xpath.test.js`,
  `tests/tainted-open-redirect.test.js`), plus 66 new
  parameterized cases in the inter-procedural battery
  (three new detectors × 22 templates, now covering all
  ten parser-based detectors) and import-resolution
  cases for the new tables; verify-install 11/11.
- Docs: three new detector docs
  (`docs/detection-tainted-ldap-v1.md`,
  `docs/detection-tainted-xpath-v1.md`,
  `docs/detection-tainted-open-redirect-v1.md`); §11
  addendum in `docs/parser-taint-scope-v1.md`;
  `SKILL.md` (both copies), `docs/README.md`, and
  `docs/import-resolution-v1.md` updated. No phase
  movement (F5 ~99%, remaining gap is the
  second-language parser, round 108).

### Round 106: import resolution (require/ESM) on the shared taint engine (2026-11-29)

- A sink reached through an import now resolves to its
  canonical sink, for all seven parser-based detectors
  at once, with no detector's finding rules changed
  (sources, sanitizers, and the judged argument are
  exactly as before). Four spellings resolve: a direct
  require member (`require('child_process').exec(d)`),
  a namespace alias (`const cp =
  require('child_process'); cp.exec(d)`), a
  destructured require (`const { exec } =
  require('child_process'); exec(d)`), and the ESM
  equivalents (`import { exec } from 'child_process'`,
  `import cp from 'child_process'`, `import * as cp
  from 'child_process'`). Direct calls are judged like
  any direct sink call (finding only when the judged
  argument is tainted); aliased calls follow the alias
  rule (reported with any argument). Import bindings
  are hoisted like function declarations; assignment
  binds the module too (`let cp; cp =
  require('child_process')`); an identifier re-alias
  propagates the module binding; a bare-root identity
  (`const cp = child_process`, `const mydb = db`) binds
  as that root.
- Per-detector import tables (`moduleRoots` /
  `moduleBareSinks`, pinned by tests): command
  execution `child_process` / `node:child_process`;
  path traversal `fs` / `node:fs`; SSRF `http` /
  `node:http`, `https` / `node:https`, `axios`, plus
  bare sinks `request` → `request` and `node-fetch` →
  `fetch`; SSTI `ejs`, `pug`, `nunjucks`,
  `handlebars`; deserialize `js-yaml` → `yaml` only
  (the `yaml` package is NOT mapped — its API is
  `parse`, not `load`). SQL and XSS carry no table:
  SQL sink roots are receiver variable names, not
  modules, and XSS sinks are DOM globals.
- The round-105 bare-sink collision quirk is
  reconciled, not changed: a destructured name
  colliding with a bare sink (`request`) is judged as
  the bare sink, because the direct-sink check runs
  first — whether the source is a bare identifier or
  a require call.
- Parser (`src/detection/js-parser.js`): import
  declarations now parse with bindings tracked
  (side-effect, default, namespace, and named imports
  with `as` aliases, string-literal module
  specifier); anything outside that set falls back to
  the pre-round-106 structural skip, so a record with
  an exotic import still scans. Dynamic import
  (`import('mod')`) is skipped structurally. The
  round-101 keyword limitation is unchanged: a bare
  identifier named `get` does not parse, so a record
  calling `get(...)` is skipped, not scanned.
- Pinned exclusions (tested): dynamic require, a
  concatenated module name, an unknown module, a
  relative path, re-export (named and star), a
  module-object assignment (`module.exports =
  require(...)`), object-property indirection (the
  deep-alias pin — identifier re-aliasing propagates,
  property indirection does not), and a shadowed
  `require`.
- Pin changes: the round-100/103/104/105 pins that
  said these import spellings were unresolved are
  retired — the affected cases moved to
  `tests/import-resolution.test.js` as positives, with
  the move recorded in the detector test files and
  the detector docs. SQL's `require('pg').query` and
  deserialize's `require('yaml').load` stay pinned as
  non-sinks.
- Tests: 1297 total (1292 pass, 0 fail, 5 skip) —
  9 new tests in `tests/import-resolution.test.js`;
  verify-install 11/11.
- Docs: new `docs/import-resolution-v1.md`; §10
  addendum in `docs/parser-taint-scope-v1.md`;
  `SKILL.md`, `docs/README.md`, and the detector docs
  updated. No phase movement (F5 ~99%, remaining gap
  is the second-language parser, round 108).

### Round 105: three AST detectors — tainted-SSTI, path-traversal, SSRF (2026-11-28)

- Three parser-based detectors on the shared taint engine
  (`src/detection/taint-engine.js`), all thin wrappers
  with no new sink shape (round 104's config tables
  already cover them): `tainted-ssti` (CWE-1336,
  severity high — template-engine sinks `ejs.render` /
  `compile`, `pug.compile` / `render`,
  `nunjucks.renderString`, `handlebars.compile`,
  first argument judged; CWE-1336 is the
  template-engine-specific CWE, not the broader CWE-94;
  a constant template with a tainted data object is not
  flagged), `tainted-path-traversal` (CWE-22, severity
  high — `fs` path sinks `readFile` / `readFileSync` /
  `writeFile` / `writeFileSync` / `createReadStream` /
  `createWriteStream` / `readdir` / `readdirSync` /
  `unlink` / `unlinkSync`, first argument judged;
  `path.join` does not sanitize; path containment
  checks are not modeled as sanitizers), and
  `tainted-ssrf` (CWE-918, severity high —
  outbound-request sinks `fetch`, `request`, `http.get` /
  `request`, `https.get` / `request`, `axios.get` / `post`
  / `put` / `delete` / `request`, first argument judged;
  the bare names `fetch` and `request` ARE sinks —
  distinctive globals, unlike `query` or `render`; an
  options object as the first argument is judged as a
  whole). Each reports a sink call only when its judged
  argument is tainted (`tainted-arg`, chain proves the
  flow, inter-procedural since round 101) or when the
  call is reached through an alias (`aliased-call`).
- One small additive engine fix (`aliasSinkOf` in
  `src/detection/taint-engine.js`): a bare-name sink
  bound to a new name (`const f = fetch`,
  `const f = unserialize`) now resolves as an alias of
  that sink — before this fix only member-expression
  aliases resolved. The fix only affects identifiers
  that ARE bare-name sinks; the pre-existing AST
  detectors are unchanged (their test files pass
  unmodified). Deliberate exclusions, pinned by tests:
  SSTI `renderFile` / `nunjucks.render` / `res.render` /
  bare `render` / three-part calls / tainted data
  object; traversal `existsSync` / `mkdir` /
  `res.sendFile` / `fs.promises.*` / bare `readFile` /
  tainted second argument; SSRF `window.fetch` /
  `XMLHttpRequest.open` / `WebSocket` / three-part
  calls / tainted second argument / a destructured
  alias colliding with a bare sink name. A bare
  identifier literally named `get` does not parse
  (round-101 keyword limitation) — a record calling
  `get(...)` is skipped, not silently scanned.
- Tests: 19 new tests each in `tests/tainted-ssti.test.js`
  and `tests/tainted-path-traversal.test.js`, 20 in
  `tests/tainted-ssrf.test.js` (all sink spellings, taint
  flows, aliases, safe patterns, envelope, resolution
  limits); the round-101 inter-procedural battery now
  parameterizes over all seven parser-based detectors
  (+66 tests). Full suite green; no behavior change to
  the four existing AST detectors.

### Round 104: fourth AST detector — tainted-xss (2026-11-28)

- Fourth parser-based detector (`tainted-xss`, CWE-79,
  severity high): tracks taint from function parameters and
  `process.argv` to HTML sinks on the shared taint engine
  (`src/detection/taint-engine.js`). XSS sinks are not all
  calls, so this round is the first to EXTEND the engine
  for a new sink shape (round 103 needed no engine
  change): assignment sinks (`innerHTML`, `outerHTML` —
  judged on the assigned value, any receiver, including
  `+=` and computed properties), method sinks
  (`insertAdjacentHTML` — matched by method name alone,
  whatever the receiver), and a per-sink judged-argument
  index (`argIndex`, default 0: `insertAdjacentHTML`
  judges its second argument, the HTML, because its first
  is the position constant). All three are config tables
  in the engine; the three earlier AST detectors define
  neither new table and behave exactly as before — the
  round-100 "first argument only" pin is generalized to
  "one judged argument per sink", not dropped.
- Sinks (JavaScript): `document.write` / `document.writeln`
  (fixed-root calls, first argument judged), `insertAdjacentHTML`
  (second argument judged), `innerHTML` / `outerHTML`
  assignments. A sink is reported only when the judged
  value is tainted (`tainted-arg`, chain proves the flow,
  inter-procedural since round 101), when the assigned
  value is tainted (`tainted-assign`, new evidence type
  `ast-assign` carrying the target and property), or when
  the call is reached through an alias (`aliased-call`:
  `const w = document.write`, `const { write } = document`,
  `const f = el.insertAdjacentHTML`). Deliberate
  exclusions, pinned by tests: `textContent` / `innerText`
  are safe by construction; jQuery `.html()` is not a sink
  (no jQuery modeling); a three-part call
  (`window.document.write(...)`) is not resolved; a
  destructured method sink is not resolved; `Object.assign`
  into `innerHTML` is not a sink; `document.write`'s second
  and later arguments are not judged.
- Tests: 21 new tests in `tests/tainted-xss.test.js` (all
  sink shapes, taint flows, aliases, safe patterns,
  envelope, resolution limits); the round-101
  inter-procedural battery now parameterizes over all four
  parser-based detectors (tainted-xss joins the three
  earlier ones). Full suite green; no behavior change to
  the three existing AST detectors.

### Round 103: third AST detector — tainted-sql (2026-11-28)

- Third parser-based detector (`tainted-sql`, CWE-89,
  severity high): tracks taint from function parameters and
  `process.argv` to SQL query sinks on the shared taint
  engine (`src/detection/taint-engine.js`) — the first
  detector built on the engine without touching it: the new
  module is a thin wrapper over `createTaintDetector(config)`
  with only its sink table and finding metadata. No engine
  change was needed.
- Sinks (JavaScript, the common driver call-site shapes):
  `db`, `pool`, `connection`, `client`, `conn`, each with
  `query` and `execute` (10 sinks). A sink call is reported
  only when its first argument is tainted (`tainted-arg`,
  chain proves the flow, inter-procedural since round 101)
  or when it is reached through an alias (`aliased-call`:
  `const q = db.query`, `const { query } = db`). A
  parameterized query — constant SQL with placeholders plus
  a parameter array — is not flagged: only the first
  argument is judged, so the safe pattern falls out of the
  same rule. Deliberate exclusions, pinned by tests: a bare
  `query(...)` is not a sink (too generic), a three-part
  call (`app.db.query(...)`) is not resolved, `prepare` is
  not a sink in this round, and a tainted second argument
  (the parameter vector) is not judged.
- Tests: 19 new tests in `tests/tainted-sql.test.js` (all
  ten sink spellings, taint flows, aliases, parameterized
  queries, sanitizer, envelope, resolution limits); the
  round-101 inter-procedural battery now parameterizes over
  all three parser-based detectors (tainted-sql joins
  tainted-deserialize and tainted-command-execution), so
  the shared-engine coverage grows with the detector set.
  Full suite green; no behavior change to the two existing
  AST detectors.

### Round 102: park Meta integration items — local-only F0/F1 completion criteria (2026-11-28)

- Meta integration items parked, not deleted (user decision 28 Nov
  2026): the "Expected future integration evidence" section of
  `SKILL.md` (official manifest format + installation location,
  official-integration invocation, supported permission model,
  approved local-lab test) moves verbatim to the new
  `docs/meta-integration-deferred-v1.md`, with persona indexing
  as a fifth parked item and a restoration rule. `SKILL.md` (both
  copies, byte-identical) now carries a "Phase completion (local
  scope)" section instead.
- F0/F1 completion criteria rewritten to local scope only: F0 is
  complete when the skill is distributed versioned via GitHub
  plus custom-skill install with `verify-install` green; F1 is
  complete when it is invocable through the supported local paths
  (the `sentinel` CLI and the custom-skill shell invocation) with
  the local permission model documented. The same criteria are
  applied to the knock-on phases (F2: check-env reports local
  capabilities accurately; F3: scope/policy cover local
  registration and enforcement; F8: release process and CI guards
  in place and green).
- Phase movement (criteria change, no behavior change): F0 ~60% →
  100%, F1 ~80% → 100%, F2 ~99% → 100%, F3 ~99% → 100%,
  F8 ~99% → 100% — each phase's only remaining items were the
  parked Meta items. F4 (~90%, first real fetch), F5 (~99%,
  second language parser), F6 (~95%), F7 (~99%, HackerOne/
  Bugcrowd templates unverified against the live platforms'
  forms) are unchanged. The 1.0 release gate now rests on a
  first real fetch only (`docs/release-process-v1.md`).
- Reconciliation of every Meta reference in the repo (see the
  inventory in `docs/meta-integration-deferred-v1.md`): six docs
  rewritten (SKILL.md, release-process, operator-sessions,
  scope-explain, scope-list-default-path, controlled-wrapper);
  dated addenda over preserved records (implementation-status,
  check-env-audit); the docs index lists the new doc. Historical
  records (CHANGELOG, capability evidence, PRD/SAD) and factual
  status statements (README, adapt-to-agent) are retained as
  written and listed in the inventory with reasons.
- Incidental fix found while editing: `docs/release-process-v1.md`
  still said `verify-install` is "10/10 since round 98" — the
  eleventh check landed in round 99; now "11/11 since round 99".
  No detector, policy, kill-switch, invocation-path, or release
  behavior changed in this round.

### Round 101: inter-procedural taint + sanitizer modeling on a shared engine (2026-11-28)

- Shared taint engine extracted (`src/detection/taint-engine.js`):
  the round-95/100 per-detector analyzer copies are gone;
  `tainted-deserialize` and `tainted-command-execution`
  are thin wrappers over `createTaintDetector(config)` with
  their sink tables and finding metadata. All 35 pre-existing
  parser-detector tests pass on the shared engine unchanged
  (no behavior change from the refactor).
- Inter-procedural taint (call graph): taint flows from a
  call site into a callee, through return values, IIFEs, and
  function aliases; a helper never called (or called only
  with clean arguments) is still analyzed once with its
  parameters as sources (the round-95 fallback). The evidence
  chain proves the cross-function flow (e.g. `parameter 'req'
  of function 'handle' -> req.body -> parameter 'd' of
  function 'parse'`). Termination guards: a recursion set
  (direct and mutual recursion fall back to the unknown-call
  convention), a depth cap of 8 nested call-site analyses
  (deeper helpers are still flagged via the fallback), and
  per-function memoization (tainted / clean / fallback).
  Methods are not resolved through the graph, there is no
  `this` modeling and no import resolution, and when several
  flows reach one sink site the first chain wins
  (deterministic, pinned by a test). Documented in
  `docs/inter-procedural-taint-v1.md`.
- Sanitizer modeling (explicit allow-list in the engine):
  `Number`, `parseInt`, `parseFloat`, `Boolean`,
  `Number.parseInt`, `Number.parseFloat` cleanse taint
  (their return values cannot carry a string payload);
  encoding and content-preserving calls
  (`encodeURIComponent`, `encodeURI`, `String`,
  `JSON.stringify`, string methods) do NOT cleanse, and a
  user binding shadowing a sanitizer name disables it.
  An unknown `validate()` is still not modeled. Documented
  in `docs/sanitizer-modeling-v1.md`, with each allow-list
  entry and each exclusion pinned by a test.
- 45 new tests in `tests/inter-procedural-taint.test.js`
  (parameterized over both detectors, plus one shared-engine
  test): cross-function and multi-hop flows with exact chains,
  hoisting, fallback pins, recursion and depth-cap termination,
  IIFE / arrow-var / alias resolution, return-taint identity /
  constant / global-source, sanitizer positives, negatives,
  shadowing, wrapper-through-sanitizer, and nested sinks
  inside sanitizer arguments.
- Docs: two new docs (`docs/inter-procedural-taint-v1.md`,
  `docs/sanitizer-modeling-v1.md`); dated §6 addendum in
  `docs/parser-taint-scope-v1.md` (the §5 items are done);
  the two detector docs updated (inter-procedural behavior,
  sanitizer allow-list) and one correction carried in both:
  earlier versions wrongly said unknown-call return values
  were clean — the engine has always returned tainted for
  an unknown call with a tainted argument. `SKILL.md`
  (sixth/seventh detector paragraphs + See-list) updated
  and copied byte-identical to
  `skills/sentinel-bounty/SKILL.md`.
- Limits that stand: JavaScript only; no import resolution
  (round-100 pins: `require('child_process').exec`,
  `const cp = child_process`); only the first argument is
  judged (tainted argument vectors still not covered);
  methods not resolved through the call graph; no
  reachability proof. No phase moves beyond F5: the
  inter-procedural engine is the second AST capability
  the F5 100% target needs (a second language parser is
  still open). No Meta items touched; no F6/policy change;
  no new release tag.

### Round 100: second AST detector — tainted-command-execution (2026-11-28)

- Second parser-based detector (`tainted-command-execution`,
  seventh real detector): reuses the taint engine proven by
  `tainted-deserialize` (round 95) — the same hand-written
  stdlib-only subset parser (`src/detection/js-parser.js`)
  and the same analyzer design, parameterized by this
  detector's sink table — on command-execution sinks
  (`child_process.exec`, `execSync`, `spawn`, `spawnSync`,
  `execFile`, `execFileSync`; the JS-relevant subset of
  `dangerous-call`'s command-exec pattern). A sink call is
  reported only when its first argument is tainted (from a
  function parameter or `process.argv`) or the call is
  reached through an alias (`const e = child_process.exec`,
  `const { exec } = child_process`); a direct sink call
  with a clean argument is not reported (the regex detector
  already flags it), and a finding never carries a literal
  value or a source line. Registered in
  `src/detection/detector.js` (`getDetector`) and in the
  `sentinel detect` help text and comment block; the
  round-99 CLI-help-vs-registry test covers the new id.
  Documented limits (same as round 95, plus one new):
  JavaScript only, intra-procedural only, no sanitizer
  modeling, no import resolution
  (`require('child_process').exec` and `const cp =
  child_process` are not resolved), and only the first
  argument is judged — a tainted argument vector (second
  argument of `spawn` / `execFile`) is not covered in this
  round. `child_process.fork` is not a sink. The analyzer
  stays a per-detector copy (the repo's self-contained
  detector pattern); a shared-engine refactor is future
  work, listed in the new detector doc
  (`docs/detection-tainted-command-execution-v1.md`). 17 new
  tests in `tests/tainted-command-execution.test.js`. No
  phase moves beyond F5: the second AST class was the
  named next step toward F5 100%, which still needs
  inter-procedural taint, sanitizer modeling, and a second
  language.

### Round 99: CI hardening + regression (2026-11-28)

- CI hardening for the lessons of the four-red-run saga (rounds
  91–92): the Windows simulation preload is committed as
  `scripts/fake-win32.cjs` (rounds 91–98 used a `/tmp` copy the VM
  wipes on every restart), and a new `.github/workflows/ci-guards.yml`
  runs the suite, the simulation through the committed preload,
  `verify-install`, and the changelog rule on every push and pull
  request; `windows-test.yml` is unchanged. A new pre-push gate
  (`scripts/pre-push-check.cjs`, `npm run pre-push`) runs the same
  four steps locally, and its changelog rule requires every
  code-touching commit to carry its CHANGELOG.md entry in the same
  commit (round 94's entry missed its commit and landed as
  follow-up `683169c`); it is opt-in, never installed as a hook.
  `verify-install` grows from 10 checks to 11 with `ci-guards`
  (workflow/preload/script consistency, PASS-vacuous when no guard
  files are present). A new log archiver
  (`scripts/fetch-windows-logs.cjs`) downloads one Windows CI run's
  logs into `logs_<check_suite_id>-<shortsha>/`, rate-limit aware.
  Regression tests pin the paid-for lessons: simulation
  effectiveness (`process.platform` really reads `win32`), the
  workflow's shape, the changelog rule against scratch git repos,
  the archiver against a stub API, the ci-guards check, and CLI-help
  vs detector-registry completeness (round 95's missing fifth-detector
  sentence). No phase moves: this round hardens CI, regression, and
  procedure, not a capability.

