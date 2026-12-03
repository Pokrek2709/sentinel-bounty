# Detection: Solidity Digest Scope v1 (Round 171)

Detector `solidity-digest-scope` — the forty-eighth
real detector and the TWELFTH Solidity detector. It flags
a signed entry parameter that moves value but is not
bound by the signature digest that authorizes the entry.
One finding per (digest helper, unbound parameter), at
the digest helper's definition line.

## The confirmed flaw: relay-r-e1

`RelayExecutor.execute`
(`corpus/relay/r-e1/RelayExecutor.sol:144-150`) takes a
signed `ExecuteAndWithdrawRequest` plus a
solver-supplied `callResolver` address and
`callResolverData` payload. The oracle signature is
genuine and `_validateRequest` (`:188`) verifies it over
the digest from `_executeAndWithdrawRequestDigest`
(`:364`). That digest binds twelve request fields
(inChainId, inCurrency, outChainId, outCurrency,
outAmountMinimum, depository, orderAddress, receiver,
data, fees, nonce, deadline) but binds neither the
resolver address nor its payload. A mempool
front-runner can call `execute` first with its own
resolver, reuse the same signed request, and take the
solver spread — confirmed by Foundry PoC 2/2 tests (see
the relay-r-e1 label). The flaw is digest scope: the
signature is real, the verification passes, and the
check cannot tell the substitution happened, because
the substituted parameters were never part of what was
signed. No earlier detector asks "does this signature
bind that parameter", including
`solidity-signature-replay`, which checks replay
protection on the message, not the message's coverage.

## CWE choice: CWE-347, not CWE-284 or CWE-841

The flaw maps to **CWE-347 (Improper Verification of
Cryptographic Signature)**. The verification is improper
because the digest it verifies fails to commit to the
parameters that decide where the funds go — the check
passes for a signature that was never meant to
authorize the resolver choice. The signature is genuine
and the comparison is correct; what is wrong is the
content of the verified data.

CWE-284 (Improper Access Control) is the wrong
assignment: no access check is missing or bypassed.
`execute` is designed without a caller permission and
the oracle role check in `_validateRequest` passes —
the failure is in what the signature covers, not in
who may call. The relay-r-e1 label already carries
CWE-284 for the access-control aspect under a different
rule; the digest-scope label (relay-r-e1-digest)
carries CWE-347, and this detector reports
`cwe_id: CWE-347`, severity `high`,
`vulnerability_type: digest scope`.

CWE-841 (Improper Enforcement of Behavioral Workflow)
is the wrong assignment too: no multi-step ordering is
violated. The flaw is the content of one signed
message, not the order of steps. This detector reports
`cwe_id: CWE-347`.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the reentrancy detector (round 108): the JavaScript
taint engine is JavaScript-specific, so this detector is a separate
analysis over the Solidity subset AST (`src/detection/sol-parser.js`,
see `docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-digest-scope-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized to
  `schemas/finding.schema.json` the same way.
- `walkExpression` and `callName` in `sol-guards.js` —
  the shared expression walker and callee-name reader,
  so the Solidity detectors read calls the same way.

Even the envelope is its own function following the
signature-replay pattern (batch / single, content cap,
finding cap, ids from the record, parse error →
`skipped`), because that envelope's `scanRecord` parses
Solidity and runs the digest-scope analysis. This
detector's `scanRecord` rejects a record whose
`language` is present but not `solidity` / `sol`.

Run it with:

```
sentinel detect --detector solidity-digest-scope --input <record.json>
```

The record's `content` is the Solidity source. A record that fails
to parse is counted in `skipped` with a parse-error message — never
scanned approximately.

## The chain: helper, validator, entry

The rule links three functions in the same contract:

1. **Digest helper.** An internal/private function whose
   body contains `keccak256(abi.encode(...))` (or
   `abi.encodePacked`) and whose arguments bind member
   accesses `<req>.field` off one of its parameters
   (`req`, any name). The bound set is the field names
   reached that way. The request parameter is the
   parameter with the most such accesses; a helper that
   binds no member access off any parameter (a bare hash
   of locals, e.g. `_hashFees`) is not a request digest.
   The subset AST drops mutability and return types, so
   the `view` / `pure` qualifier and the `bytes32`
   return the design names are not observable here —
   visibility plus the digest shape is the operational
   rule.
2. **Validator.** A function (other than the helper)
   that calls the digest helper AND verifies a signature
   over the digest result: `ecrecover` / `ECDSA.recover`
   compared against an expected address, or
   `SignatureChecker.isValidSignatureNow` / member
   `.isValidSignatureNow(`. The digest result may reach
   the verification through a local variable assigned
   from the helper call (`bytes32 digest =
   _requestDigest(request); ... isValidSignatureNow(digest,
   signature)`). A function that calls the helper and
   only returns the digest (a public hash reader such as
   `hashExecuteAndWithdrawRequest`) verifies nothing and
   is not a validator.
3. **Signed entry.** An external/public function that
   calls the validator (one hop, same contract). Its
   consumed parameters are its parameters except the
   request struct (the argument passed to the validator
   in the request position, or any parameter typed as
   the request struct) and the parameters the validator
   call carries besides the request (the oracle address,
   the signature bytes).

## What counts as bound

A field counts as bound when `<req>.field` appears
anywhere in the `abi.encode` argument list, whatever
the accessor shape:

- Direct: `request.outAmountMinimum`.
- Nested in another hash: `keccak256(bytes(request.inChainId))`,
  `keccak256(request.inCurrency)`.
- As an argument to a helper call: `_hashFees(request.fees)`.

The helper's request parameter may carry any name
(`request`, `req`): the bound set is read off that
parameter's accesses, and the match against a consumed
entry parameter is by field name, so a rename on
either side changes nothing. A digest that encodes the
whole request at once (`abi.encode(TYPEHASH, request)`)
binds every field by construction, which the detector
cannot enumerate — the helper is skipped whole, not
flagged.

## What counts as value-moving consumption

A consumed parameter counts when a fund-moving
operation references it — either directly in the entry
body, or in the body of an internal function the entry
calls with the parameter as a bare-identifier argument
(one hop; the callee's parameter at the same position
is the name searched in the callee body). A fund-moving
operation is a member call that moves value by shape
(`.transfer` / `.transferFrom` / `.call` /
`.delegatecall`, any receiver), an external call
through a cast receiver (`Iface(x).fn(...)`), or an
external call on a lowercase-named receiver
(`x.fn(...)` — an instance or a parameter, not a
library or type name such as `Utils` or `ECDSA`).
Referencing is a subtree mention: the parameter may
sit in the receiver, in the cast, or in the arguments
— a payload forwarded as an argument to the resolver
call counts, because the resolver call is the step
that spends it. On relay-r-e1, `callResolver` is
consumed by `HUB.transfer(callResolver, ...)` in
`_runCalls` (`:278`) and `callResolverData` by
`ICallResolver(callResolver).execute(..., callResolverData)`
(`:288`).

## What is NOT a finding

- **A digest helper with no signature verification
  anywhere.** An unsigned hash binds nothing, so its
  scope is not an authorization flaw. Pinned by a test.
- **A consumed parameter bound in the digest** — by
  field name, in any accessor shape above, under any
  request-parameter name. Pinned by a test.
- **A consumed parameter used only in an event emit**
  (`emit Executed(callResolver, callResolverData)`).
  An emit moves no funds. Pinned by a test.
- **`address(this)` and constants.** They are not
  parameters, so they never enter the consumed set.
- **A whole-request encode** (`abi.encode(TYPEHASH,
  request)`): the helper is skipped, as above.
- **A parameter passed to an internal call inside a
  larger expression.** The position mapping needs a
  bare-identifier argument; anything else is left
  unmapped, not guessed.

## False-positive profile

The detector cannot prove the unbound parameter can
actually be substituted for reachable inputs. A
parameter the entry always derives from the signed
request itself, or a resolver the entry always pins to
a trusted address, still flags — the pattern is
identical to the substitutable one. The reviewer checks
whether the parameter can actually be chosen by a
caller; when it cannot, the finding is a false positive
by design.

Two shape limits can also over-flag. A view-only
external call that merely references a parameter
(`token.balanceOf(holder)`) marks the holder consumed,
because the external-call shape cannot tell a view
from a move. And a library call on a lowercase-named
receiver is read as an external call. Both are
documented narrowings of the consumption rule, not
silent behavior. A finding here is a candidate for
manual review, the same posture as every detector in
this repo.

## Limits carried over from the parser

The Solidity subset parser (round 108, §12) parses the
contracts this detector needs; anything outside the subset
fails the parse loudly and the record is skipped, never
scanned approximately. Same-contract resolution only: a
digest helper, validator, or fund-moving callee in a
base contract in another file — or in a same-file base —
is not resolved (the chain is read off one contract's
own functions). The consumption hop is bounded to one
level, and the validator hop to one level; a chain that
needs two hops is missed, not misreported.

## Measurement

`tests/solidity-digest-scope.test.js` (13 tests, all
pass) measures the rule on fixtures and on the real
relay-r-e1 file:

- Relay-shaped positive fixture (digest binds six
  request fields; entry consumes `callResolver` +
  `callResolverData` through `_runCalls`): 2 findings,
  both at the `_requestDigest` definition line, with
  the bound fields, the validator `_validateRequest`,
  the entry `execute`, and the consuming site in the
  evidence.
- `ecrecover` validator variant (compared recovery
  through a local): 2 findings, same shape.
- Real file `corpus/relay/r-e1/RelayExecutor.sol`: 2
  findings — `callResolver` and `callResolverData` —
  both at line 364 with function
  `_executeAndWithdrawRequestDigest` and the twelve
  bound fields in the evidence. This is the G-20
  target (1/1 on the labeled shape).
- Negatives, all 0 findings: resolver and payload
  bound in the digest (nested shapes, helper parameter
  renamed); digest helper with no signature
  verification anywhere; consumed parameters used only
  in an event emit.
- Envelope: empty content, oversize content, and a
  non-Solidity language are skipped; batch input scans
  each record; non-object input throws
  `DETECTOR_INVALID_INPUT`.

Full suite after this round: 2,830 tests (2,825 pass,
0 fail, 5 skip) — the suite was 2,817 tests (2,812
pass, 0 fail, 5 skip) before this round, and this
round adds the 13 digest-scope tests. `node
bin/sentinel.js verify-install` reports 11/11.
