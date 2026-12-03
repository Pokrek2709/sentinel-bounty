# Detection: Solidity Fee Cap v1 (Round 172)

Detector `solidity-fee-cap` — the forty-ninth
real detector and the THIRTEENTH Solidity detector. It flags
a fee field copied without an upper bound into a payload
that a signed entry returns for signing. One finding per
(entry, builder, fee field), at the struct literal's
definition line.

## The confirmed flaw: relay-b-01

`LighterVmPayloadBuilder.buildPayload`
(`corpus/relay/b-01/LighterVmPayloadBuilder.sol:95-101`)
takes `BuildPayloadParams` and calls
`_buildTransferPayload` (`:270`), which decodes
`params.data` into `LighterTransferInput` (carrying
`usdcFee`), builds a `LighterTransferRequest` struct
literal (`:283`) with `usdcFee: input.usdcFee` copied
verbatim, and returns `abi.encode(LighterPayload({
... parameters: abi.encode(request) }))`.
`hashesToSign` (`:104`) signs that payload via EIP-191
(`MessageHashUtils.toEthSignedMessageHash`). No
upper-bound check on `input.usdcFee` exists anywhere
in the builder. The fee is paid from the shared Lighter
depository balance (`FROM_ACCOUNT_INDEX`) while only
`params.amount` is burned from the spender's own Hub
balance, so any spender can set an arbitrary fee and
drain the shared pool — confirmed by Foundry PoC 3/3
tests (see the relay-b-01 label). The signature is
genuine and covers the fee; the flaw is that nothing
caps what the fee can be. `amount` is not part of the
flaw: it passes through `_toUint64(params.amount)`
(`:291`), whose body holds `if (value >
type(uint64).max) revert ValueExceedsUint64(value)` —
a width check, which this detector counts as a bound.
No earlier detector asks "is this fee field capped
before it enters a signed payload".

## CWE choice: CWE-770, not CWE-400, CWE-682, CWE-347, or CWE-284

The flaw maps to **CWE-770 (Allocation of Resources
Without Limits or Throttling)**. The fee is an
allocation of funds drawn from a shared depository
balance, and the builder places no limit on it — the
allocation is unbounded by construction. The label
(relay-b-01) already carries CWE-770, and this
detector reports `cwe_id: CWE-770`, severity `high`,
`vulnerability_type: unbounded fee`.

CWE-400 (Uncontrolled Resource Consumption) is the
wrong assignment: that weakness is consumption that
exhausts a resource and denies it to others — a loop
or a flood that starves the pool. Here the fee is a
bounded-by-nothing charge on a single transfer, not a
consumption loop or a flood, and the harm is the
uncapped charge itself, not exhaustion of the pool
through repeated consumption.

CWE-682 (Incorrect Calculation) is the wrong
assignment too: no arithmetic is wrong. The value is
copied exactly from the decoded input into the struct
literal; the flaw is the missing cap, not the
computation.

CWE-347 (Improper Verification of Cryptographic
Signature) is the wrong assignment: the signature
verifies correctly and the fee IS part of the signed
message — the digest scope is complete, so this is
not a digest-scope flaw. That is the
`solidity-digest-scope` detector's question, and its
answer here is clean.

CWE-284 (Improper Access Control) is the wrong
assignment: no caller check is missing.
`buildPayload` is meant to be called by the allocator,
and the flaw is the uncapped value it accepts, not
who may call. This detector reports `cwe_id: CWE-770`.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the reentrancy detector (round 108): the JavaScript
taint engine is JavaScript-specific, so this detector is a separate
analysis over the Solidity subset AST (`src/detection/sol-parser.js`,
see `docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-fee-cap-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized to
  `schemas/finding.schema.json` the same way.
- `walkExpression` and `containsRevertCall` in `sol-guards.js` —
  the shared expression walker and revert reader, so the
  Solidity detectors read bodies the same way.

Even the envelope is its own function following the
digest-scope pattern (batch / single, content cap,
finding cap, ids from the record, parse error →
`skipped`), because that envelope's `scanRecord` parses
Solidity and runs the fee-cap analysis. This
detector's `scanRecord` rejects a record whose
`language` is present but not `solidity` / `sol`.

Run it with:

```
sentinel detect --detector solidity-fee-cap --input <record.json>
```

The record's `content` is the Solidity source. A record that fails
to parse is counted in `skipped` with a parse-error message — never
scanned approximately.

## The chain: signing surface, builder, fee field, bound, entry

The rule links three functions in the same contract:

1. **Signing surface.** The contract has a function
   that returns a hash for signing: a function named
   `hashesToSign` / `hashToSign`, or a function whose
   body calls `toEthSignedMessageHash` /
   `toTypedDataHash` / `isValidSignatureNow`, a bare
   `ecrecover`, or `ECDSA.recover`. On relay-b-01,
   `hashesToSign` signs via
   `MessageHashUtils.toEthSignedMessageHash`.
2. **Payload builder.** A function whose body holds a
   struct literal (or an `abi.encode` call) whose value
   flows to a return — directly (`return
   abi.encode(...request...)`), through a return
   variable (`Request memory request =
   Request({...}); ... return abi.encode(request)`),
   or through a nested encode (`parameters:
   abi.encode(request)` inside the returned
   `LighterPayload` literal). The flow is read off
   return-statement mentions with a fixpoint over
   variable assignments, so a literal assigned to a
   variable that is later encoded and returned still
   counts.
3. **Fee field.** A struct-literal property (or an
   encode argument) whose field name matches /fee/i,
   or whose value names a /fee/i source
   (`input.usdcFee`, `fee`, `params.fee`), with a
   value that comes from a builder parameter or a
   local decoded from one. A local counts as decoded
   from a parameter when its initializer mentions a
   parameter (or another decoded local) — `input` is
   `abi.decode(params.data, ...)` — read to a
   fixpoint over declarations and assignments.
4. **Bound check.** In the builder, a `require` /
   `assert` whose argument holds a comparison
   (`<=`, `<`, `>=`, `>`) on the fee value, its
   source, or an alias local assigned from it
   (`uint64 fee = input.usdcFee; require(fee <=
   cap)`); or an `if` whose test holds such a
   comparison and whose branch reverts
   (`if (input.usdcFee > MAX_FEE) revert
   FeeTooHigh();`); or a one-hop helper call on the
   fee value whose body holds such a comparison on
   its own parameter at the same position
   (`_toUint64(input.usdcFee)`, whose body holds
   `if (value > type(uint64).max) revert ...`).
   A fee capped against any other side counts — a
   constant, a config value, a state variable, or
   the transfer amount (`require(input.usdcFee <=
   params.amount)`); the comparison itself is the
   bound, whatever it bounds against.
5. **Signed entry.** An external/public function that
   calls the builder (one hop, same contract). A
   builder that is itself external/public counts as
   its own entry. On relay-b-01, `buildPayload`
   calls `_buildTransferPayload`.

## What is NOT a finding

- **A fee bound by `require(fee <= cap)`** — by
  the fee source, or by an alias local assigned
  from it. Pinned by a test.
- **A fee bound through a helper width check**
  (`usdcFee: _toUint64(input.usdcFee)`). Pinned by
  a test.
- **A builder with no signing surface anywhere in
  the contract.** A payload nobody signs carries no
  signed-fee flaw. Pinned by a test.
- **A builder with no fee field** — a struct
  literal with no /fee/i property and no /fee/i
  value. Pinned by a test.
- **An unbounded numeric field that is not
  fee-named** (`amount: input.amount` with no
  bound). The rule starts from fee fields only, per
  the gap plan — other unbounded numeric fields are
  out of scope this round. Pinned by a test.
- **A fee value from a constant or a state
  variable** instead of a parameter or a decoded
  input (`usdcFee: 0`, `usdcFee: FEE`). A fixed fee
  is capped by construction.
- **A signing helper or a bound-check helper in
  another file.** Same-contract resolution only.

## False-positive profile

The detector cannot prove the fee can actually reach
the transfer uncapped for reachable inputs. A fee the
backend always validates before the transfer
executes still flags — the pattern is identical to
the unvalidated one, and the detector cannot see the
backend. The reviewer checks whether the fee can
actually be chosen by a caller and whether anything
downstream caps it; when it cannot, the finding is a
false positive by design.

Two shape limits can also over-flag. A fee field
whose name matches /fee/i by accident (a field that
holds something else but happens to carry `fee` in
its name) flags, because the fee identification is
name-based. And a width check on a type max counts
as a bound even though it caps nothing
economically — a `uint64` fee can still be
astronomically large — so a fee wrapped in
`_toUint64` stays silent by design, and the reviewer
checks whether the width is the only cap. Both are
documented narrowings of the rule, not silent
behavior. A finding here is a candidate for manual
review, the same posture as every detector in this
repo.

## Limits carried over from the parser

The Solidity subset parser (round 108, §12) parses the
contracts this detector needs; anything outside the subset
fails the parse loudly and the record is skipped, never
scanned approximately. Same-contract resolution only: a
signing function, a builder, or a bound-check helper in
a base contract in another file — or in a same-file base —
is not resolved (the chain is read off one contract's
own functions). The bound search is bounded to the
builder body plus one helper hop; a cap two hops away,
or a cap in a modifier, is missed, not misreported. A
digest helper in another file does not count as a
signing surface.

## Measurement

`tests/solidity-fee-cap.test.js` (13 tests, all
pass) measures the rule on fixtures and on the real
relay-b-01 file:

- Relay-shaped positive fixture (builder decodes
  `data` into `input`, copies `usdcFee:
  input.usdcFee` verbatim into the `Request` literal,
  returns the encoded payload, `hashesToSign` signs
  via EIP-191): 1 finding, at the struct literal's
  line, with the entry, the builder, the field
  `usdcFee`, the source `input.usdcFee`, and the
  signing function in the evidence; `amount` (through
  `_toUint64`) is not a finding.
- Entry variant (`buildPayload`): 1 finding, with
  the entry name in the title, the description, and
  the proof of concept.
- Real file `corpus/relay/b-01/LighterVmPayloadBuilder.sol`: 1
  finding — `usdcFee` from `input.usdcFee` — at line
  283 with function `_buildTransferPayload`, entry
  `buildPayload`, signing function `hashesToSign`.
  This is the G-21 target (1/1 on the labeled shape).
- Negatives, all 0 findings: fee bound by
  `require(fee <= cap)`; fee bound through a helper
  width check; builder with no fee field; unbounded
  numeric field that is not fee-named; builder with
  no signing surface anywhere.
- Envelope: empty content, oversize content, and a
  non-Solidity language are skipped; batch input scans
  each record; non-object input throws
  `DETECTOR_INVALID_INPUT`.

Harness and FP-sweep numbers (recall over the labeled
corpus, findings over the 118-file clean set) are
filled in by the coordinator after Builder B lands
the relay-b-01 label and the sweep runs — the numbers
above are the ones this round measured itself on
fixtures and on the real b-01 file.

Full suite after this round: 2,843 tests (2,838 pass,
0 fail, 5 skip) — the suite was 2,830 tests (2,825
pass, 0 fail, 5 skip) before this round, and this
round adds the 13 fee-cap tests.
`node bin/sentinel.js verify-install` reports 11/11.
