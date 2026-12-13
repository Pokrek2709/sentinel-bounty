# Detection: Solidity Weak Randomness v1 (Round 110)

Detector `solidity-weak-randomness` — the twenty-first real
detector and the SIXTH Solidity detector. It flags
block-derived entropy used as randomness: `block.timestamp`,
`block.number`, `blockhash(...)`, `block.difficulty` /
`block.prevrandao`, `block.coinbase` feeding a hash, a
modulo, a seed variable, or a division whose result
decides a branch. One finding per
entropy-source site, with the context named in the
evidence.

## CWE choice: CWE-338, not CWE-337

Predictable randomness maps to **CWE-338 (Use of
Cryptographically Weak PRNG)**. Block data is public
before the transaction executes and, for
`block.timestamp` and `block.coinbase`, partly chosen by
the block producer — the "PRNG" itself (hash or modulo
of block data) is weak and predictable. CWE-337
(Predictable Seed in PRNG) is the closest sibling: it
covers a predictable seed fed into an otherwise sound
generator. Here the block data IS the generator — the
hash / modulo of block data is the whole "PRNG" — so
CWE-338 is the right mapping. This detector reports
`cwe_id: CWE-338`, severity `medium`,
`vulnerability_type: weak randomness`.

## Why block data is not randomness

- `block.timestamp`: public in advance, and the block
  producer can shift it within a small window.
- `block.number`: fully predictable.
- `blockhash(...)`: public once the block exists, and
  only the last 256 blocks are even available.
- `block.difficulty` / `block.prevrandao`: `prevrandao`
  is the post-merge randomness beacon, but it is known
  to the block proposer in advance — it is NOT secure
  randomness either.
- `block.coinbase`: chosen by the block producer.

Any "random" value derived from these sources can be
computed in advance by an attacker (or, as a
miner/validator, influenced), who then only submits the
transaction when it wins.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the reentrancy detector (round 108): the JavaScript
taint engine is JavaScript-specific, so this detector is a separate
analysis over the Solidity subset AST (`src/detection/sol-parser.js`,
see `docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-weak-randomness-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized to
  `schemas/finding.schema.json` the same way.
- `renderExpression` in `sol-guards.js` (round 110) — the
  shared evidence renderer.

Even the envelope is its own function following
`createTaintDetector`'s pattern (batch / single, content cap, finding
cap, ids from the record, parse error → `skipped`), because that
factory's `scanRecord` parses JavaScript and runs `TaintAnalyzer`.
This detector's `scanRecord` parses Solidity instead, and it rejects
a record whose `language` is present but not `solidity` / `sol`.

Run it with:

```
sentinel detect --detector solidity-weak-randomness --input <record.json>
```

The record's `content` is the Solidity source. A record that fails
to parse is counted in `skipped` with a parse-error message — never
scanned approximately.

## What counts as weak randomness

A block-entropy source is flagged ONLY when it sits in a
randomness context — one of four:

- **(a) Inside a hash call** — `keccak256(...)`,
  `sha256(...)`, `sha3(...)` (the classic
  `uint(keccak256(abi.encodePacked(block.timestamp,
  msg.sender))) % n`). The source may be nested inside
  `abi.encodePacked` or any other call inside the hash
  arguments; the context flag propagates through.
- **(b) As an operand of `%`** — the classic "random in
  range" (`block.timestamp % 100`,
  `uint(blockhash(block.number - 1)) % 100`). The source
  may be nested inside the operand's subtree
  (`(block.timestamp + x) % 100`).
- **(c) As a seed initializer** — the initializer of a
  variable, or the right side of an assignment, whose
  target name matches `/seed|random|rand|entropy/i`
  (`uint256 seed = block.timestamp;`). The name match is
  case-insensitive.
- **(d) Division-as-bit-extraction** (round 162, G-11)
  — a `/` whose dividend is entropy-derived, and whose
  result reaches a branch condition or a comparison.
  "Entropy-derived" is tracked by a limited
  single-function value flow, not by a name list: a
  variable initialized or assigned from a block-entropy
  source (any shape the detector already knows, casts
  included) is entropy-derived, taint follows
  re-assignment in the same function to a fixpoint, and
  a division result flows through further assignments
  the same way. The dividend may hold the source
  directly (`uint256(blockhash(block.number - 1)) /
  FACTOR`) or through a tainted variable (`blockValue /
  FACTOR`). The divisor side is not checked: dividing
  BY entropy is not the bit-extraction shape. The
  branch use may be a branch condition (`if` / `while`
  / `for` / `do-while` test, ternary test) or any
  comparison (`==`, `!=`, `<`, `<=`, `>`, `>=`), and
  may sit behind further derived variables
  (`coinFlip = blockValue / FACTOR; bool side =
  coinFlip == 1 ? true : false; if (side == _guess)`).
  The evidence pins all three lines: source line,
  division line (`divisionLine`), branch line
  (`branchLine`); `kind` is `block-entropy-division`.
  Round 199: a clock source (`block.timestamp` /
  `block.number`) as the MINUEND of a subtraction is a
  duration, not entropy (`elapsed = block.timestamp -
  lastUpdate` feeding interest math, the
  AdaptiveCurveMathLib shape) and does not taint the
  division context; the subtrahend is still scanned,
  and hash sources (`blockhash`, `block.prevrandao`)
  keep tainting through subtraction. Hash, modulo and
  seed contexts are unchanged.

When more than one context applies (a hash inside a
modulo, a seed that is a hash), the evidence names the
first in priority order hash, then modulo, then seed,
then division —
`kind` is `block-entropy-hash`, `block-entropy-modulo`,
`block-entropy-seed`, or `block-entropy-division`. A `blockhash(...)` call's
arguments are NOT scanned for further sources: the
argument is a block SELECTOR (`blockhash(block.number -
1)`), not entropy — the blockhash result is the
randomness, the number inside it is not. That keeps one
`blockhash` site to one finding.

### Round 162 (G-11): why the division context exists

Ethernaut CoinFlip (`corpus/ethernaut/coinflip/CoinFlip.sol`)
hid its entropy behind a cast and a division, not behind
a hash / modulo / seed shape:

```solidity
uint256 blockValue = uint256(blockhash(block.number - 1));  // line 14
uint256 coinFlip = blockValue / FACTOR;                     // line 21, FACTOR = 2^255
bool side = coinFlip == 1 ? true : false;                   // line 22
if (side == _guess) { ... }                                 // line 24
```

All three original contexts miss at once: `blockhash`
is the outermost call, not a hash argument; the code
divides, it never takes a modulo; the names used
(`blockValue`, `lastHash`, `coinFlip`) match no seed
pattern. Division by 2^255 extracts the top bit of the
blockhash as the coin side, and the blockhash is public
before the flip transaction executes — the outcome is
predictable. The gap plan offered two fixes: add the
three CoinFlip names to the seed list, or track the
value flow instead. The round took the second option:
names tied to one file would overfit and miss the next
file that spells its variables differently, while the
flow catches the shape wherever it appears. The seed
list is unchanged — `blockValue`, `lastHash`, and
`coinFlip` are not in it. The flow never leaves the
function body: a division result passed to another
function, or returned and branched on by a caller, is
not traced.

## What is NOT a finding

Block data is legitimate in most code, and the context
restriction is the whole point of this detector:

- **Deadline checks** — `require(block.timestamp >=
  start)` — a comparison, not randomness.
- **Deadline arithmetic** — `uint256 deadline =
  block.timestamp + 1 days` — `+`, not `%`, and the
  target name is not seed-like.
- **Logging** — `emit Tick(block.timestamp)`.
- **A hash of user input only** —
  `keccak256(abi.encodePacked(msg.sender, nonce))` —
  has no block source.
- **`block.gaslimit`** — not in the source list, never a
  finding (it is a block property, not an entropy source
  this detector models).
- **A division with no branch behind it** —
  `uint256 q = blockValue / FACTOR; return q;` — the
  quotient is only stored or returned, never used in a
  branch or a comparison.
- **A comparison with no division behind it** —
  `if (lastHash == blockValue) { revert(); }` — an
  anti-replay check on an entropy-derived variable, not
  randomness. The comparison leg alone never flags;
  only the division leg does.

## Deliberate exclusions, pinned by tests

- **A seed variable used later is not traced.**
  `uint256 seed = block.timestamp;` is flagged by rule
  (c), but a later `keccak256(seed)` is not traced back
  to the seed — that needs data flow, not one expression.
  A documented limitation. The division context (d) is
  the one place this detector does trace a value, and
  only inside a single function body, only from a
  division to a branch — never across functions, and
  never from a seed or hash use.
- **Modifier bodies are not scanned** — randomness does
  not live in modifiers (unlike authorization checks,
  which do — see the tx.origin detector).
- **A finding is a candidate for manual review**: the
  detector cannot tell whether the "random" value guards
  anything with value at stake. A lottery built on
  `block.timestamp % 100` is a real finding; a
  cosmetic random pick with nothing at stake is the same
  pattern and the reviewer dismisses it.

## Limits carried over from the parser

The Solidity subset parser (round 108, §12) parses the
contracts this detector needs; anything outside the subset
(assembly, try/catch, struct-constructor arguments) fails
the parse loudly and the record is skipped, never scanned
approximately.
