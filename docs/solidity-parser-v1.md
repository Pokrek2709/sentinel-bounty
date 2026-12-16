# Solidity Subset Parser v1 (Round 108)

A hand-written Solidity subset parser (`src/detection/sol-parser.js`):
tokenizer + recursive-descent parser producing an AST with 1-based
line/column positions. Stdlib-only, synchronous, deterministic, and it
never executes the code it parses.

## Why hand-written

The second language needs structure (contracts, state variables,
functions, external calls, state writes in order) that a regex cannot
see, and the skill installs and verifies offline, so an npm parser is
out of scope this round. `@solidity-parser/parser` was evaluated (MIT,
the community-standard Solidity grammar) and NOT adopted: it would
need a vendoring story that does not exist yet, and the prototype's
first Solidity class does not need a full grammar. It remains the
documented upgrade path if the detector set grows beyond what the
subset grammar covers. That is a future decision (round 119's
Acorn-vendoring decision covers the same question for JavaScript), not
a blocker for this round.

The model is `src/detection/js-parser.js` (round 95): the same
tokenizer + recursive-descent shape, the same error discipline, the
same test posture (valid code parses, unsupported syntax fails loudly).

## Grammar covered

- Programs: `pragma`, `import`, `using` (skipped structurally — no
  analyzable code), `contract` / `library` / `interface`, free
  functions, free file-level constants (`uint256 constant WAD =
  1e18;`, round 156), `struct` / `enum` (bodies skipped), `event` /
  `error` / user-defined value types (skipped to `;`).
- Contracts: inheritance lists (`is A, B("arg")` — base constructor
  arguments skipped), `layout at erc7201("...")` in the contract
  header (round 156), state variables (including `mapping`,
  visibility, mutability, `override`, initializers), functions,
  `constructor` / `receive` / `fallback`, modifiers (name +
  arguments recorded; bodies parsed; `override` after the parameter
  list, round 156), user-defined value types inside contracts
  (round 156).
- Function headers: visibility, mutability, `virtual` / `override`,
  modifiers in any order, `returns (...)`. Interface functions without
  bodies are accepted (`body: null`). FunctionDefinition nodes record
  `visibility` (`external` / `public` / `internal` / `private`, null
  when unqualified — internal by the language default) since round
  109; the access-control detectors only flag external/public
  functions.
- Statements: blocks, variable declarations (including tuple
  declarations `(uint a, uint b) = ...` with empty slots),
  assignments (simple and compound), `if` / `else`, `for` / `while` /
  `do-while`, `return` / `break` / `continue`, `emit`, `unchecked {}`
  blocks, `delete`, `revert` (round 109: `revert NotOwner();`,
  `revert("reason");`, `revert();` parse as RevertStatement nodes —
  before that `revert` was a reserved word with no statement form, so
  the if-revert guard the access-control detectors recognize could
  never fire through the parser).
- Expressions: literals (numbers with `_` separators, fractions,
  exponents, and units — `1 ether`, `30 days`; strings; booleans),
  member / index / call (including call options `{value: ...}` —
  critical for `.call{value:}("")`), `new`, type conversions
  (`address(x)`, `payable(x)`, `type(X)`), unary / binary / ternary,
  `msg.sender` / `msg.value` / `block.timestamp` / `tx.origin`,
  tuple type lists holding array types in `abi.decode`
  (`(Call[], Sweep[])` → `TypeExpression` nodes, round 156;
  `[n]` stays an index expression, never a type).

## What fails loudly

Anything outside the subset fails with a `SolParseError` carrying
line and column — the caller counts that record in `skipped`, it never
falls back to scanning text with a regex. Pinned by tests:

- Unbalanced braces, unterminated strings and block comments,
  unexpected characters.

## Inline assembly — skipped, not parsed (round 128)

An `assembly { ... }` statement parses to an `AssemblyStatement`
node whose Yul contents are never analyzed. The block is skipped at
token level with balanced braces — strings are single tokens, so a
`}` inside a string cannot close the block early, and nested Yul
blocks (`function f() { ... }`) nest correctly. The optional dialect
string (`assembly "evm"`) and flags (`("memory-safe")`) are consumed
first.

Why skip instead of fail: round 127's Merkl audit lost ALL Solidity
coverage of `DistributionCreator.sol` to a single benign `mstore`
block (line 708, truncating a memory array to its length) — every
one of the 10 Solidity detectors skipped the whole file. A partial
answer about the analyzable 99% of a file is worth more than no
answer, as long as the unanalyzed part is named honestly.

Documented miss: a state write via `sstore` inside assembly is
invisible to every detector — a contract that moves state only
through inline assembly has no automated coverage for those writes.
The `AssemblyStatement` node carries no children, so every
detector's statement walker treats it as a no-op; no detector
re-parses assembly text with a regex.

## try / catch (round 131)

A `try <external call> [returns (...)] { body } catch [...] { }`
statement parses to a `TryStatement` node: the tried expression and
the try body are parsed (and therefore analyzed); catch-clause
bodies are skipped, not analyzed — a documented miss in the same
treatment class as assembly. A catch clause may be bare
(`catch {}`), named (`catch Error(string memory reason) {}`), or
parenthesized (`catch (bytes memory) {}`).

Two parser changes were needed to make this work, and both are
pinned by tests:

- Call-options disambiguation: a `{` after a callee in expression
  position used to be unconditionally treated as call options
  (`callee{value: 1}(args)`). A try body puts a block right after
  the tried call (`try token.permit(...) {} catch {}`), so the
  parser now only treats the `{...}` as call options when a `(`
  follows its closing brace (`looksLikeCallOptions` lookahead).
  A genuine `try callee{value: 1}() {} catch {}` still parses as
  call options.
- The tried expression is parsed with the same expression parser
  as any other call; a `returns (...)` clause is consumed after it.

Why parse instead of fail: before round 131, Aave v3's `Pool.sol`
failed every Solidity detector at its two `try ... permit` sites,
and the whole file lost coverage — the same failure mode as the
assembly case in round 127/128.

## Named mapping values, array literals, tuple declarations, empty tuples (round 134)

Four more constructs, all found one sweep at a time against
real Symbiotic Core V2 code (tag `v2.0.0`):

- **Named mapping values.** Round 131 added named mapping
  KEYS (`mapping(address user => uint256)`); the VALUE name was
  not consumed, so `mapping(address account => bool value)`
  failed. `parseType` now consumes an optional value name after
  the value type. Affected files: VaultV2:85,
  UniversalDelegator:61, LiquidLaneAdapter:56, ThreeFAdapter:48,
  BaseDelegator:59, AdapterRegistry:15.
- **Array literals in expressions.** `[uint256(0), 0]` as a
  ternary branch (CheckpointsV2:382) failed: `[` was not an
  expression opener. `parsePrimary` now has a `[` branch that
  returns an `ArrayExpression`.
- **Tuple declaration elements.** `(, bytes memory
  returnDataInternal) = address(this).call(...)`
  (UniversalDelegator:101) failed in the expression parser:
  a tuple element that is a declaration (type + location
  qualifier + name, or a bare name) is now consumed as a
  `VariableDeclarator` node by a `parseTupleElement` helper in
  the `(` branch of `parsePrimary`. (Statement-level tuple
  declarations already parse via `tryParseTupleDecl` into a
  `VariableDeclarationStatement`; the expression-level gap is
  what blocked this line.)
- **Empty tuple.** `abi.encodeCall(fn, ())`
  (UniversalDelegator:102) failed: `(` immediately followed by
  `)` ran `parseExpression` on the closing paren. `()` now
  parses as an empty `TupleExpression`.

Why parse instead of fail: before round 134, six of the
fifteen Symbiotic files lost all detector coverage to the
named-value gap (60 skipped invocations), CheckpointsV2 lost
all ten to the array-literal gap, and UniversalDelegator lost
all ten to the tuple gaps — the same silent-coverage-loss
failure mode as rounds 127/128/131, and one that also hid a
real finding once (see the methodology defect in
`docs-archive/symbiotic-core-v2-audit-r134.md`: findings without
session/target/asset ids were counted as "skipped").

## Function-type qualifiers (round 180)

Two gaps, both found in one sweep against real Agglayer
vault-bridge code (deployed source, round 180) — and both with
the same silent-coverage-loss failure mode as rounds
127/128/131/134: before the fix, `VaultBridgeToken.sol` failed
to parse at all, so all 13 detector invocations on that file
were skipped and the file was never swept.

- **Function-type qualifiers in `parseType`.** A function type
  used as a parameter — `function(address, uint256) internal`
  (`VaultBridgeToken.sol:402`, the `receiveUnderlyingToken`
  callback parameter of
  `_depositUsingCustomReceivingFunction`) — failed: the
  `function` branch of `parseType` handled only a `returns
  (...)` clause after the parameter list, not visibility
  (`internal` / `external`) or mutability (`pure` / `view` /
  `payable`) qualifiers. `parseType` now consumes those
  qualifiers, plus an optional `returns (...)`, in any order
  after a function-type parameter list.
- **State variables of function type.** `function (`
  (a parenthesis immediately after the `function` keyword) was
  dispatched to `parseFunction` and failed; it is a state
  variable declaration, not a function definition
  (`function(uint256) internal _cb;`). `parseContractPart` now
  dispatches `function (` to `parseStateVariable`. (The first
  edit landed on `parseTopLevel` — the first matching site —
  and was reverted; the fix belongs in `parseContractPart`,
  where contract members are dispatched.)

Two new tests in `tests/sol-parser.test.js` (round 180): the
exact `VaultBridgeToken.sol:402` shape (function type with an
`internal` qualifier as a parameter) and the
external/pure/returns + return-type + function-typed state
variable shapes. Parser suite: 46/0 (was 44).

## Safety properties

- Comments (line, block, and NatSpec `///` / `/** */`) are stripped
  by the tokenizer and string contents are single tokens, so sink
  text inside a comment or a string never becomes a call node.
- Positions are 1-based line/column, taken from the first token of
  each node.
- A reserved word can never be a type name: without that guard
  `delete x;` would parse as a variable declaration of type `delete`
  named `x`. The guard makes the declaration attempt fail and fall
  back to expression parsing, where `delete` is a unary operator.
- A `for`-init declaration does not consume its `;` — the `;` is the
  separator between init and test.

## Known limitations

- Base contracts from another file are not resolved (see the
  reentrancy doc — the detector still analyzes the contract with its
  own variables).
- `using ... for ...` directives are skipped structurally; a library
  function bound with `using for` is not inlined.
- Free functions at file scope are parsed but not analyzed by the
  reentrancy detector (which analyzes contract functions).
- No `abi.encode*` / `abi.decode` special-casing: they parse as
  ordinary calls, which is all the current detector needs.

## Slice expressions (round 192)

Solidity slices (`x[start:end]`, `x[start:]`, `x[:end]`, `x[:]`)
parse to a `SliceExpression` node (`object`, `start`, `end` — either
bound may be null). A slice is a copy, not an element access, so it
is deliberately NOT a `MemberExpression`: detectors that look for
computed index access do not match it. Chained forms
(`x[4:][0]`) parse as a `MemberExpression` over a `SliceExpression`.
Found while auditing Chainlink VRF v2.5: `abi.decode(extraArgs[4:], ...)`
in `VRFCoordinatorV2_5.sol:232` previously failed every detector with
`expected ']' after computed member but found ":"`. Tests in
`tests/sol-parser.test.js` (all four forms, slice in `abi.decode`,
chained slice-then-index, plain index unchanged).

## Unit scaling and state-variable qualifiers (round 200)

A numeric literal's unit (`1 ether`, `30 days`) was recorded
on the Literal node since round 108, but nothing downstream
applied the scale: `DEFAULT_EB_PER_VALIDATOR / 1 ether`
rendered — and read — as a division by 1, which is why the
rounding detector could not safely exempt exact constant
division (round 199). Round 200 adds the one place the scale
is applied: `scaledLiteralValue(node)` in `sol-parser.js`
returns the literal's exact integer value as a BigInt, or
null when no exact integer value can be proven (a bare
fraction, a fraction the unit does not make whole, a
negative exponent that does not divide evenly). Scales:
`wei` 1, `gwei` 1e9, `ether` 1e18; `seconds` 1, `minutes`
60, `hours` 3600, `days` 86400, `weeks` 604800, `years`
31536000 (365 days, per the language definition).
`1.5 ether` folds to 15e17 exactly. Detectors that need a
literal's VALUE must use `scaledLiteralValue`, never the raw
token text; the shared evidence renderer
(`renderExpression` in `sol-guards.js`) now renders the unit
too (`1 ether`, not `1`).

State-variable declarations also record their `qualifiers`
(visibility, mutability, `override`) on the
StateVariableDeclaration node — previously skipped. The
rounding detector's constant folder trusts only declarations
whose qualifiers include `constant`; an `immutable` is set
in the constructor and a plain state variable can change, so
neither proves a value. The sol-file-index indexes file-level
`constant` declarations and resolves them import-aware
(`resolveFileConstant`, same selection rules as
`resolveStruct`: named imports win, an unresolvable
side-effect import vetoes, ambiguity is null). Tests in
`tests/sol-parser.test.js`, `tests/sol-file-index.test.js`,
and `tests/solidity-rounding.test.js` (round 200 sections).
