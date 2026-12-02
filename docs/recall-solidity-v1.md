# Solidity recall v1 (round 150, Track A)

## Purpose

Measure the 11 Solidity detectors against labeled Solidity ground
truth from `corpus/labels.json` (the round-149 corpus). This round
measures only: no detector behavior changed, no label changed, no
harness semantics changed. The per-bug analysis below is the input
for the gap plan in round R154.

Status (2026-12-02, round 150): baseline reproduces r149 exactly;
Solidity recall 42.9% (3/7 measured labels). The sharpest result:
two of the three `solidity-access-control` misses on confirmed
access-control bugs are parser blindness — the shared Solidity
parser rejects the file before any detector pattern runs — and the
harness records both as `no-finding`, hiding the mechanism.

## Ground truth measured

21 Solidity labels in `corpus/labels.json`:

| Source | Labels | Measured | No-detector |
| --- | --- | --- | --- |
| damn-vulnerable-defi | 8 | 0 | 8 |
| ethernaut | 8 | 4 | 4 |
| uniswap-c1 | 1 | 1 | 0 |
| relay | 4 | 2 | 2 |
| **Solidity total** | **21** | **7** | **14** |

The 8 Damn Vulnerable DeFi labels are no-detector: no detector
claims their flaw class (flash-loan, governance, and upgrade
abuse). That is a coverage gap, not a miss. The 3 Rust labels are
out of scope here — round R152. Relay N1 (TypeScript) and B-01
(unbounded fee) are no-detector.

## Baseline reproduction

Command (coordinator, 2026-12-02):

```text
node scripts/measure-recall.cjs --out /tmp/recall-r150-baseline.json
```

| Metric | r149 | r150 | Difference |
| --- | --- | --- | --- |
| Labels | 24 | 24 | 0 |
| Measured | 10 | 10 | 0 |
| No-detector | 14 | 14 | 0 |
| Caught | 3 | 3 | 0 |
| Missed | 7 | 7 | 0 |
| Recall (measured) | 30.0% | 30.0% | 0 |
| Recall Solidity | 42.9% (3/7) | 42.9% (3/7) | 0 |
| Recall Rust | 0.0% (0/3) | 0.0% (0/3) | 0 |
| Unknown findings (baseline) | 3 (all Rust files) | 3 (all Rust files) | 0 |
| Warnings (oversize) | 0 | 0 | 0 |

The baseline reproduces r149 on every number. No unknown Solidity
finding appears in the baseline run.

## Recall per detector

From the baseline only, over labels that expect that detector:

| Detector | Caught / Total | Recall |
| --- | --- | --- |
| solidity-reentrancy | 1 / 1 | 100% |
| solidity-access-control | 2 / 5 | 40.0% |
| solidity-weak-randomness | 0 / 1 | 0% |
| solidity-unprotected-initializer | — | not measured — no labels |
| solidity-rounding | — | not measured — no labels |
| solidity-tx-origin | — | not measured — no labels |
| solidity-oracle-dependence | — | not measured — no labels |
| solidity-signature-replay | — | not measured — no labels |
| solidity-unchecked-call | — | not measured — no labels |
| solidity-cross-function-reentrancy | — | not measured — no labels |
| solidity-unchecked-erc20-transfer | — | not measured — no labels |

A detector with no expecting label is "not measured", never 0%.

## Recall per source (Solidity)

| Source | Measured | Caught | Missed | Recall |
| --- | --- | --- | --- | --- |
| ethernaut | 4 | 3 | 1 | 75.0% |
| uniswap-c1 | 1 | 0 | 1 | 0% |
| relay | 2 | 0 | 2 | 0% |
| damn-vulnerable-defi | 0 | — | — | not measured — all 8 labels no-detector |

## Per-bug table (measured Solidity labels)

| id | Detector expected | Function | Status | Reason | Findings |
| --- | --- | --- | --- | --- | --- |
| ethernaut-fallback | solidity-access-control | (any) | caught | — | 1 |
| ethernaut-fallout | solidity-access-control | (any) | caught | — | 3 |
| ethernaut-reentrancy | solidity-reentrancy | (any) | caught | — | 1 |
| ethernaut-coinflip | solidity-weak-randomness | (any) | missed | no-finding | 0 |
| uniswap-c1 | solidity-access-control | modifyLiquiditiesWithoutUnlock | missed | no-finding | 0 |
| relay-r-e1 | solidity-access-control | execute | missed | no-finding | 0 |
| relay-d-01 | solidity-access-control | execute | missed | no-finding | 0 |

All four Solidity misses carry reason `no-finding` with 0
findings. No Solidity miss is `wrong-function`, `oversize`, or
`detector-error` in this run — but the reason label hides the
mechanism for two of them; see "The `no-finding` label hides
parse failures" below.

## What solidity-access-control looks for

Source: `src/detection/solidity-access-control.js`. `analyzeSolidity`
(`:378`) checks only functions with a body and `external`/`public`
visibility (`:75`, `:388`). The guard check runs first (`:393-394`):
when `hasAccessControl` calls a function guarded, the function is
skipped whole, body unseen.

A guard, per `src/detection/sol-guards.js`, is one of: a modifier
in the explicit `ACCESS_MODIFIERS` list (`sol-guards.js:63` —
`onlyOwner`, `onlyRole`, `onlyGovernor`, and kin; not a generic
`only*` prefix rule), a modifier whose own body is guarded
(`delegatedModifierGuard`, `sol-guards.js:426`),
`require(msg.sender == <x>)`, `require(<role-call>(..., msg.sender))`,
`if (msg.sender != <x>) revert(...)`, or a call to an internal auth
helper whose body is guarded on every path (`bodyAuthCallGuard`,
`sol-guards.js:405`). Not a guard: `require(tx.origin == ...)`,
`assert(msg.sender == ...)`, `whenNotPaused`, `onlyInitializing`,
and `nonReentrant` (`sol-guards.js:47` — a reentrancy guard, not an
access guard). Modifiers and auth helpers resolve only when defined
in the same contract or a base in the same file.

Sensitive operations are searched only inside the entry function
body, with no tracking across functions. `collectStateWrites`
(`:161`) gathers state writes (assignment, update, `delete`,
shadow-aware). `collectSensitiveCalls` (`:296`) gathers `.call` /
`.transfer` / `.send` on any receiver except `address(this)`
(`:74`, `:307`), `selfdestruct`, and `delegatecall`. One finding
per function, at the first operation in source order.

Not searched: internal call chains (a public function that only
calls an internal function moving funds stays unseen); whether a
signature covers a given parameter; whether an existing guard is
adequate (a require on the wrong address still counts as a
guard); and intent — a function designed to be public is still
flagged.

## The `no-finding` label hides parse failures

`classifyResult` (`scripts/measure-recall.cjs:223-243`) treats a
run as `detector-error` only when `result.error` is a non-empty
string. Parse failures land in the envelope's `errors[]` array
plus `skipped: 1`; the classifier reads `errors[]` only for the
oversize regex, so a parse failure with zero findings falls
through to `no-finding`. Two of the four Solidity misses below
are parse failures recorded under the wrong reason. The
measurement numbers stand — the detector produced zero findings
on those files — but the reason label misstates the mechanism.
Fixing the classifier is a gap-plan item for R154, not a change
made in this round.

## Miss analysis

### uniswap-c1 — `modifyLiquiditiesWithoutUnlock`

The detector stays silent here in two layers, and the first
layer dominates: the whole file fails to parse, so no function
reaches pattern matching. The detector envelope returns
`findings: 0, skipped: 1` with `failed to parse content as
Solidity: expected '{' but found "override" (line 156, column
62)`. The trigger line is
`corpus/uniswap-c1/PositionManager.sol:156`, `modifier
onlyIfApproved(address caller, uint256 tokenId) override {`; a
second occurrence sits at `:162`, `modifier
onlyIfPoolManagerLocked() override {`. The parser
(`src/detection/sol-parser.js`) rejects `override` on a modifier.

The second layer stands on its own and was tested: on a copy
with `override` removed from both modifiers, the file parses
and the detector still returns zero findings (coordinator
verification, 2026-12-02). The body of
`modifyLiquiditiesWithoutUnlock` (`PositionManager.sol:182-188`)
holds a single call, `_executeActionsWithoutUnlock(actions,
params);` — an ordinary internal call, not a state write, not
`.call` / `.transfer` / `.send`, not `selfdestruct`, not
`delegatecall`. The fund movement sits two internal hops away:
the SWEEP branch in `_handleAction` (`:271-273`) calls `_sweep`,
and `_sweep` (`:499-502`) runs `currency.transfer(to, balance)`
over the whole contract balance of that currency. `_pay`
(`:528-537`) is internal too and pays from the contract's own
balance when the payer is the contract. Because `_sweep`, `_pay`,
and `_handleAction` are all internal, none is an entry point the
detector checks. The guard question never arises: `isNotLocked`
(`:175`, `:185`) is not in `ACCESS_MODIFIERS`, its definition
sits outside this file so modifier delegation cannot resolve it,
and its content checks lock state, not `msg.sender`. The submit
text (`~/workspace/bugbounty-defi/uniswap/SUBMISSION-C-1.txt:14,23,27-35`)
names the same chain: public entry + SWEEP action + `_sweep` +
`_pay`. This flaw shape — a dispatcher whose danger is
caller-chosen action code forwarded to an internal sweep — sits
outside the shape the detector searches: the sensitive operation
must sit in the entry function body itself.

### relay-r-e1 — `RelayExecutor.execute`

This file parses clean (`skipped: 0, errors: []`), so the
silence here is a pure scope question, not the parser.
`execute` sits at `corpus/relay/r-e1/RelayExecutor.sol:144-150`:
`external nonReentrant`, with no access modifier and no
`require(msg.sender == ...)` in its body. A direct call to
`hasAccessControl` confirms `guarded: false, via: null` —
`nonReentrant` is not an access guard (`sol-guards.js:47`). The
internal call `_validateRequest` (`:151`, defined at `:188`)
checks `if (!hasRole(ORACLE_ROLE, oracleMultisig))` (`:193`),
but that check never names `msg.sender`, so it is not a guard
under the detector rules and `_validateRequest` is not a known
guarded auth helper. `execute` is unguarded by the detector
definition.

Even so, there is no finding, because the sensitive-operation
side is empty: the body of `execute` holds no direct state
write and no direct fund-moving call. All fund movement is
delegated to internal functions — `_pullOrderFunds`
(`HUB.transferFrom`, `:304`), `_chargeFees` (`HUB.transfer`,
`:333`), `_runCalls` (`HUB.transfer`, `:278`, then
`ICallResolver(callResolver).execute(...)`),
`_finalizeWithdraw` (`HUB.transfer`, `:352`, and
`ALLOCATOR.submitWithdrawRequest`, `:236`). State writes sit in
internal functions too: `usedRequests[digest] = true` (`:206`)
and `orderAddressByWithdrawRequestHash[withdrawRequestHash] =
...` (`:249`). The detector sees an external function with no
guard and no sensitive operation in its own body, and stays
silent.

A second gap sits apart from the cross-function question. The
confirmed flaw is not "no caller check" in the syntactic sense
— `execute` is designed without a caller permission and its
oracle signature is genuine. The flaw is digest scope:
`_executeAndWithdrawRequestDigest` (`:364`) binds inChainId,
inCurrency, outChainId, outCurrency, outAmountMinimum,
depository, orderAddress, receiver, data, fees, nonce, and
deadline, but it does not bind the resolver address or its
payload
(`~/workspace/bugbounty-defi/relay/SUBMISSION-R-E1.txt:26-32,46-54`).
A mempool front-runner can call `execute` first with its own
resolver, reuse the same signed request, and take the solver
spread. No detector pattern asks "does this signature bind that
parameter". Even a cross-function-tracking variant of the
detector would only flag `execute` as an unguarded entry that
moves funds — it could not name the digest-scope hole.

### relay-d-01 — `BasicCallResolver.execute`

This miss differs from the other two: the pattern should have
fired, but the file never reached pattern matching. The detector
envelope returns `findings: 0, skipped: 1` with `failed to
parse content as Solidity: unexpected token "]" in expression
(line 80, column 11)`. The trigger lines are
`corpus/relay/d-01/BasicCallResolver.sol:80-83`:

```solidity
(Call[] memory calls, Sweep[] memory sweeps) = abi.decode(
  data,
  (Call[], Sweep[])
);
```

A minimal reproduction pins the cause: a tuple type list holding
array types, `(S[], uint[])`, fails to parse, while a plain
tuple declaration and a plain array declaration parse. Because
all Solidity detectors share `sol-parser.js`, the whole file is
invisible to every detector in the family (see the bonus table
below).

Proof that this miss is purely the parser: on a copy with the
decode statement replaced by plain statements (coordinator
verification, 2026-12-02), the file parses and the detector
flags `execute` at once, with fund-call `call_.to.call`. The
original shape is exactly the shape the detector is built to
catch: `execute` (`BasicCallResolver.sol:75-79`) is `external`
with `nonReentrant` as its only modifier — not a guard — and
its body holds `call_.to.call(call_.data)` (`:89`, an arbitrary
call to a caller-chosen target) and
`HUB.transfer(sweep.recipient, sweep.tokenId, balance)` (`:100`,
sweeping the contract Hub balance to a caller-chosen recipient).
The submit text
(`~/workspace/bugbounty-defi/relay/SUBMISSION-D-01.txt:26-27`)
states there is no `_requireExecutor` check, no role, no
`msg.sender` check. Of the three access-control misses, this is
the only one that a parser fix alone would catch, with no change
to the detector rules.

### ethernaut-coinflip — `solidity-weak-randomness` on `flip`

`flip` sits at `corpus/ethernaut/coinflip/CoinFlip.sol:13-30`.
Line 14 is its entropy source:

```solidity
uint256 blockValue = uint256(blockhash(block.number - 1));
```

`blockhash(...)` is an entropy source under `isBlockEntropy`
(`src/detection/solidity-weak-randomness.js:89`), but a source
is flagged only inside one of three contexts (`:152-166`,
`:198-226`): (a) inside a hash-call argument — `HASH_CALLS`
(`:82`) holds `keccak256`, `sha256`, `sha3`, and `blockhash` is
not among them; here `blockhash` is the outermost call, not a
hash argument; (b) as a `%` operand — the code uses division
`/ FACTOR` (`CoinFlip.sol:21`), not modulo; (c) as an
initializer or assignment right side to a name matching
`/seed|random|rand|entropy/i` (`SEED_NAME`, `:83`) — the names
used are `blockValue`, `lastHash`, and `coinFlip`, none of which
match. All three contexts miss at once. The predictability is
real: `blockhash(block.number - 1)` is public before the flip
transaction executes, and division by `FACTOR` (`:7`, value
2^255) extracts the top bit as the coin side. The detector
context set covers hash-over-block-data and modulo-for-range,
but not cast-to-`uint256` followed by division-as-bit-extraction.
One parser behavior here is correct: the walk stops at the
`blockhash` argument, because `block.number` inside it is a
block selector, not entropy. Cross note: the access-control
detector does flag `flip` (state write `lastHash`, `:20`), but
the label expects `solidity-weak-randomness`, so the harness
still records a miss. The baseline returns `findings: 0` for the
expected detector.

## Contrast: the Fallback and Fallout catches

`Fallback` is caught through one finding: `contribute()`
(`corpus/ethernaut/fallback/Fallback.sol:19-25`), line 20,
`contributions[msg.sender] += msg.value;` — a state write in a
`public` function with no guard. The actual ownership grab,
`receive()` (`:32-35`) writing `owner = msg.sender`, is not the
hit: `receive` / `fallback` are not analyzed. `withdraw()`
(`:28-30`) uses `onlyOwner`, so it is guarded and skipped. The
catch lands on an ordinary state write in an ordinary public
function — the shape the detector searches.

`Fallout` is caught through three findings: `Fal1out()`
(`corpus/ethernaut/fallout/Fallout.sol:13-16`), line 14, `owner
= msg.sender;` — a misnamed constructor that became an ordinary
public function; `allocate()`, line 24, writing `allocations`;
and `sendAllocation()`, line 29, `allocator.transfer(...)` as a
fund call. Here the ownership flaw is caught directly because
the vulnerable write sits in the entry function body itself,
with no guard and no intermediary.

The core difference: on the catches, the sensitive operation
sits in the entry function body, one hop from the caller, with
a state variable or `.transfer` visible to a single-function
scan. On the misses, the operation hides behind internal-call
dispatch (uniswap-c1, relay-r-e1), behind a signature-scope hole
no detector asks about (relay-r-e1), or behind syntax the parser
rejects before any pattern runs (uniswap-c1, relay-d-01).
CoinFlip hides its entropy behind a cast and a division, not
behind a hash / modulo / seed shape.

## Override runs: the other 8 detectors

Each of the 11 Solidity detectors was run over the whole corpus
with `--detector <name>` (11 runs, exit 0; raw JSON at
`/tmp/recall-r150-det-solidity-<name>.json`). Recall under an
override is not the official recall — it scores every label
against one detector — so the numbers below are a coverage
signal, not recall:

| Detector (override) | Caught / 24 | Unknown |
| --- | --- | --- |
| solidity-reentrancy | 2 | 0 |
| solidity-access-control | 9 | 0 |
| solidity-unchecked-erc20-transfer | 3 | 0 |
| solidity-unprotected-initializer | 0 | 0 |
| solidity-rounding | 0 | 0 |
| solidity-tx-origin | 0 | 0 |
| solidity-weak-randomness | 0 | 0 |
| solidity-oracle-dependence | 0 | 0 |
| solidity-signature-replay | 0 | 0 |
| solidity-unchecked-call | 0 | 0 |
| solidity-cross-function-reentrancy | 0 | 0 |

Eight of the eleven detectors produce zero findings across the
whole corpus (24 files). Sharpest of those: `solidity-weak-
randomness` stays silent even on its own labeled file
(`ethernaut/coinflip/CoinFlip.sol`). `solidity-reentrancy` fires
on 2 files, `solidity-access-control` on 9, `solidity-unchecked-
erc20-transfer` on 3 — all absorbed as "caught" under the
override match rule because those labels carry `function: null`.

Unknown is 0 in all 11 override runs, but that does not prove
no overreach: under override, any finding on a `function: null`
label matches that label at once, so findings that would count
as unknown in the baseline are absorbed as "caught" in the
override. The clean unknown count is a property of the match
rule, not evidence about detector precision. Precision is
measured in round R153, on audited-clean code.

Bonus check (Builder B, verified by the coordinator for the
access-control column): the other 10 Solidity detectors on the
three missed files — all silent. On uniswap-c1 and relay-d-01,
all ten fail to parse with the same errors as
`solidity-access-control` (parse failure blinds the whole
detector family, not one detector). On relay-r-e1, all ten parse
clean and stay silent, including `solidity-signature-replay`,
which also never checks digest scope.

## Gap-plan inputs for R154

Measured gaps, each with its evidence pin:

1. **Parser: `override` on modifiers** — `PositionManager.sol:156`,
   `:162`. Shared `sol-parser.js`: one fix unblocks all 11
   detectors on the file.
2. **Parser: tuple type lists holding array types** —
   `BasicCallResolver.sol:80-83`. Same shared parser. This is
   the only miss a parser fix alone would catch.
3. **Cross-function tracking for access-control** — uniswap-c1
   (`:182-188` dispatching to `_sweep` at `:499-502`) and
   relay-r-e1 (all fund movement in internal functions).
4. **Digest-scope question** — relay-r-e1: no detector asks
   whether a signature binds a given parameter
   (`_executeAndWithdrawRequestDigest`, `:364`).
5. **Weak-randomness contexts** — `CoinFlip.sol:14` (outermost
   `blockhash`) and `:21` (`/ FACTOR` bit extraction); seed-name
   list misses `blockValue` / `lastHash` / `coinFlip`.
6. **Harness classifier** — `classifyResult`
   (`scripts/measure-recall.cjs:223-243`) must surface parse
   failures as their own reason instead of `no-finding`.
7. **Detector silence** — 8 of 11 Solidity detectors produce
   zero findings on the whole corpus; each needs a labeled
   ground-truth file before its recall can be stated at all.
8. **DVD coverage** — 8 labels, no detector claims their flaw
   class (flash-loan, governance, upgrade abuse).

## Not checked

- Rust labels (3) — round R152.
- Web2 detectors (JS/TS, Python, PHP) — round R151.
- Precision on audited-clean code — round R153. No finding was
  judged a false positive in this round: baseline Solidity
  unknown is 0, and override unknown is 0 under the match-rule
  caveat above.
- No detector behavior changed in this round; the gaps above
  are inputs to the R154 gap plan, not fixes.
- Raw harness output lives in `/tmp/recall-r150-baseline.json`
  and the 11 `/tmp/recall-r150-det-solidity-<name>.json` files
  (ephemeral; regenerate with the commands in this doc).
