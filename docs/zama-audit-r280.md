# Zama remainder — round 280 (17 Dec 2026)

User word "Lanjut zama" 12:32 WIB after r279 honestly
empty. Local/read-only only: no login, no submit, no
transaction, no scanner, no X. Recall 43/43, FP 12,
crossref 8/8. This round covers only the r279 remainder;
r279 surfaces were not re-audited.

## HCU per-op cost table

HCULimit.sol (2,147 lines) read in full; 30
`checkHCUFor*` functions, 321 cost entries extracted
programmatically (op x mode x type). FHEVMExecutor
(1,281 lines) Operators enum (32 members) fully mapped.

- No zero/unpriced op (minimum FheNot ebool = 2);
  unsupported branches always revert. The only operator
  without HCU is verifyInput — by design, not homomorphic
  compute; repetition is paid in gas and out of program
  scope.
- Executor/HCULimit types match 30/30; one dead
  cast-to-Bool branch (same cost 32, not a bypass).
- Width-monotonic and scalar <= encrypted everywhere; one
  small inversion: IsIn upper bucket Uint160 885,000 <
  Uint128 921,000. Calibration observation in a class
  Trail of Bits/OpenZeppelin already audited; without
  coprocessor cost evidence it cannot be called
  underpriced.
- Cheapest/most-expensive quantification: Rem euint128
  1,943,000 = 971,500x FheNot ebool, 60,719x Cast (32
  flat); FheSum 100x euint8 159,000 vs 99x Add 8,712,000
  (54.8x) — consistent with no-PBS ops / linear
  accumulation, bounded by gas and maxSize 100/60.
- Accounting clean: no `unchecked`, uint48 casts safe
  after cap checks, depth max-operand covers every
  encrypted operand (scalars correctly excluded), depth
  overwrite cannot reset without preimage, per-block cap
  global (anti-Sybil in shape), caller cannot be spoofed
  (checkHCU only from the constant Executor). Per-op costs
  are hard-coded — changing them is a UUPS upgrade
  (onlyACLOwner); limit/whitelist/allowlist setters all
  onlyACLOwner, deadline allowlister can only add.

## Generated FHE.sol

Source: wrapper v3.1.0 `@fhevm-solidity-0.13.0/lib/FHE.sol`,
9,958 lines, sha256 7142428c…, identical in the hookless
wrapper; v3.0.0 differs by 208 lines (no sum/isIn yet).
Parsed 832 functions / 72 names; normalized-template
clustering plus semantic checks: wrap = return type,
Impl op = function name (20 plaintext-first comparison
swaps legitimate), FheType literals match, isInitialized
guards on 1,188 encrypted parameters, scalar flags
consistent, allow/allowThis/allowTransient never swapped,
transient binding of op results complete. Zero
pattern deviations that change semantics.

One hardening observation: 8 `fromExternal` empty-proof
overloads wrap a handle without a type-byte check
(Executor.checkHandleType exists but FHE/Impl never call
it; same in v3.0.0). Not a candidate: in the in-scope
wrappers a wrong-type handle reverts at the first
operation against the euint64 balance (Executor requires
matching operand types) and HCU is charged on the real
type — impact unreachable in scope, class adjacent to
the OpenZeppelin transient/type audits.

## Wrapper/registry remainder

Read in full: ERC7984Upgradeable (376),
ConfidentialWrapper (503), extension (304), hookless
(27), registry (313).

- Accounting clean: floor rounding + ERC-1363 excess
  refund, unwrap pays exactly cleartext x rate, finalize
  deletes the request before transfer (revert restores,
  replay closed, payout always to the recorded
  requester). Fee-on-transfer/rebasing explicitly
  unsupported in code; live 33/33 underlying == registry
  token and balance == inferred x rate exactly. Supply
  overflow closed by the inferred check; donation DoS
  infeasible (largest inferred 7.36e13 << uint64 max).
- Denylist: every path passes `_update` (operator/from/
  to + pause); wrap/1363/unwrap/finalize check additional
  parties including the historical operator. `setOperator`
  without a check is not a bypass. BurraSec classes read
  in the audit PDFs: Apr M-1/I-1, Aug M-1 (address(this)
  not screened — Acknowledged, explicit Zama answer) and
  L-1 (observer wildcard — Acknowledged, live observer
  0/33) are known issues; May H-1/M-1/M-2 and Aug L-2 are
  handled in the deployed code.
- Registry: register/revoke/upgrade onlyOwner, no
  unprivileged race; validation is ERC165 only (underlying
  /impl unchecked = governance trust, live matches
  33/33); revoked pairs can never re-register.

## Live configuration vs docs (r255 gate)

Read-only eth_call at block 26,648,001. Matching: KMS 13
signers (docs "currently uses 13 MPC nodes"), user
threshold 9 exactly as the docs example "9 out of 13",
public 7 / kmsGen 7 / MPC 4 (inside (t=4, n-t=9], not a
contradiction), InputVerifier 3-of-5 majority per
coprocessor docs, HCU per-tx 20M + depth 5M exactly the
documented defaults, sampled HCU costs (add/mul
euint8/euint64) match the costs.md table exactly,
DAO/registry/PauserSet addresses match the addresses
page.

Config observations, not candidates: per-block HCU cap =
281,474,976,710,655 (uint48 max, effectively inactive;
docs direct readers to on-chain values), HCU allowlist
not yet active, wrapper pauser 33/33 = address(0) (the
documented breaker is the ACL), underlying deny-selector
installed on only 5/33 (cUSDC isBlacklisted, cUSDT
getBlackListStatus, cXAUt isBlocked, ctGBP isBanned,
cAUSD selector unidentified), wrapper docs lag the
registry by 7 pairs (26 vs 33).

Honest gap: actual PauserSet members not enumerable with
the permitted methods (mapping without enumeration;
eth_getLogs outside the allowed list; 11 public candidates
all isPauser=false) — the docs claim "any operator can
trigger" can neither be confirmed nor refuted. Arbitrary-
call capability of the 32 non-hookless underlyings not
audited (only cnOPAL hookless, consistent).

## Verdict

Honestly empty. No candidate passed the r237 pre-draft
gate (reachable sequence pinned + duplicate-check against
the 7 prior audits + verdict); no PoC, no draft, no
submit.

Remainder: off-chain coprocessor cost truth, TFHE/ZKPoK
cryptography and coprocessor/KMS/relayer behavior (out of
program scope), PauserSet membership, arbitrary-call
underlyings, Impl.sol delegation patterns only,
FhevmECDSA unread, private known-issue risk invisible.
