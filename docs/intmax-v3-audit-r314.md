# Intmax V3 Audit Competition — audit irisan Solidity (round 314, 18 Dec 2026)

Local/read-only. No submit/fee/deposit/login/transaction/scanner/X, no
public-network testing (program prohibits it; PoC must be local), no modal.
Detector sweep **0 invocations**, stated honestly: the target clone
(`immunefi-team/audit-comp-intmax-v3-zkp` at the exact competition pin)
arrived, but the verifier submodule checkout came back empty and its
content then failed an execution-risk check, so no target code was built,
tested, imported, or swept — manual text review only, per the standing
clone-failed-execution-risk rule. Circuit PoCs (20–40 GB RAM) were out of
the assigned slice and not attempted.

## Program verified (Immunefi information/scope/resources, read 18 Dec 2026)

- Pool $21,000 USDC, 7 Dec 2026 10:00 UTC – **20 Dec 2026 23:00 UTC**;
  KYC not required; Insights accepted; if no valid bug, 15% ($3,150)
  unlocks under the Insight formula. No Low impact. PoC runnable required
  for every report. Submit fee credits: nominal unknown (check at submit,
  needs the user's word — nothing submitted).
- Scope ~29,900 nSLOC: intmax3-zkp 20,942 (72 files) at
  `8a126b9584c7ec010b18515eb5615dba8fa643f4` (clone HEAD verified equal)
  + on-chain MLE/WHIR verifier 8,937 (22 files + 2 generated) at
  intmax-plonky2 `47cd45fddb4e9d25989b28e4241029f4f9d22f32` (gitlink pin
  verified; checkout empty, see above). No external audit commissioned;
  internal AI-assisted reviews + public issue #35 notes (KI-13).
- Assigned slice only: the 7 Solidity contracts (6,617 lines:
  IntmaxRollup 2,425; ChannelSettlementManager 1,927;
  ChannelSettlementVerifier 948; CloseFundingMaterializer 769;
  BlobKZGVerifier 477; SafeERC20 50; IPinnedMleVerifierV2 21) plus the
  explicitly limited-review areas that touch Solidity. Plonky2 circuits,
  Plonky3 AIRs, and the MLE/WHIR core are remainder, not audited here.

## Actor / trust map

Deployer (Timelock, fixed, cannot rotate/pause/upgrade/move escrow;
registers tokens append-only, channels, settlement Managers; sets KZG
verifier once, block-producer admin/producers, verifier cores at
deployment) · block-producer admin (Timelock) · block producers (single
key, allow-listed + bonded; censoring/omitting is intended behaviour) ·
daemon co-signers (2–8 per channel, N-of-N per state; one stalling is
intended, all colluding is out of scope) · fraud treasury (single key,
10% of forfeited bonds only). Permissionless: finalize, fraud proof,
attest proof data, pay withdrawals, submit/cancel close, claim,
materialize signed head, late-incoming/late-deposit claims. Harm by any
such caller is in scope; trusted-role actions as described are not.
Nothing pausable/upgradable; nine verifiers fixed at deployment, no owner,
no state-changing functions (resources page).

## Coverage denominator (r308) + surface checklist (r286)

Anchor: Immunefi scope/resources @ pins above, recorded 2026-12-18,
hash `2f5ebebe643d…` (CLI exit 0). Denominator **56 cells** (7 assets ×
8 domains: access-control, accounting-escrow, proof-binding-pi,
reentrancy-external-call, replay-nullifier, liveness-griefing,
config-pin, arithmetic-limb): **tested-negative 46, unreachable 10,
positive 0**, accounted 100%. Unreachable, with reasons: the
PinnedMleVerifierV2/MleVerifierV2 core (8 cells — submodule checkout
empty + execution-risk; the 7 Nov gas rewrite and 26 Nov proof-of-work
change postdate every verifier review and sit exactly there) and
BlobKZGVerifier polynomial-evaluation math (2 cells — attestation/
commitment surface read, evaluation arithmetic not verified, no target
execution). Excluded with reasons: Plonky2/Plonky3 circuits+AIRs
(assigned Solidity slice; circuit PoC RAM), legacy V1 / retired
always-revert entry points (program out of scope). r286 surfaces:
contracts assessed (this doc); frontend/api/sdk/relayer/keeper
unreachable (out of program scope / off-chain services out of scope);
deploy-scripts unreachable (contracts/script out of scope); docs
assessed as scope evidence only (KI-10 drift). Honestly-empty below is
over this accounted denominator — **not** proof the program is clean;
the verifier core and circuits are the largest unexamined remainder.

## Manual review — what was checked and held

- **IntmaxRollup**: deposit exact-value native / measured-delta ERC-20
  (fee-on-transfer fails closed), unregistered index reverts, no
  receive/fallback; registerToken deployer-only append-only set-once,
  code-length checked; registerChannel deployer-only (KI-06 consent is
  tracked, and registration is not permissionless at this pin),
  canonical Goldilocks identity limbs, distinct members, delegateCount
  forced 0; postBlockAndSubmitGuarded predecessor + pending-chain
  checkpoint guards, bond charge covers base + per-unfinalized-post
  stake, frozen/exited channel posts rejected via materializer journal
  (signed sub-blocks only); finalize binds submission root + batch end
  height + KZG-attested exact proof bytes + PI hash limbs, returns false
  with reason instead of reverting (intended); fraudProof convicts only
  on the pinned adapter's exact InvalidMleProof verdict — PI mismatch
  returns false, gas-starved/unevaluable revert without truncation
  (intended behaviour 5–6; KI-11 gas-grief is the known residue);
  timeout removal after 3,600 L1 blocks forfeits nothing (intended);
  truncation forfeits offender base+post stakes, reporter gets 90% of
  the offender's only, foreign stakes to treasury (self-report cannot
  profit); rollback restores block/deposit/reg chains and per-channel
  journal, never the live pending accumulators; withdrawNative/ERC20
  share proof verification, finalized-root anchor (any historical root,
  intended 10), chain re-fold PI binding, per-leaf nullifier CEI,
  global/per-token escrow ceilings underflow-revert; pull payments
  exact-amount, CEI + nonReentrant, measured token delta.
  creditChannelExit honours only the set-once materializer installed
  while escrow was empty.
- **ChannelSettlementManager**: constructor binds member set + bp slot
  to the rollup registry, challenge-period floor off-devnet, participant
  root (delegate-bearing must supply it); requestClose member/participant
  proof + era one-shot guards; submitCloseIntent two-step + grace,
  challenge replacement strictly newer (epoch, version), deadline
  clamped to horizon + min-response tail (ladder bounded); cancelClose
  strictly-newer revived version, monotone cancel floor (replay-proof),
  registered member-set injection, era restore; finalizeCloseGuarded
  digest+generation, strict deadline boundary; withdrawal/post-close
  claims registry-bound, shared nullifier sets, per-token caps
  (finalized + late-incoming), pull exact remaining cap only after
  materialization, payout record deleted before transfer. Retired
  special-close / late-outgoing / authorizeCloseFunding always revert
  (out of scope).
- **ChannelSettlementVerifier**: four statement adapters pairwise
  distinct adapter+core, chain-pinned; close 103 limbs, withdrawal-claim
  50, cancel 29, post-close 58 — all strict-equality + canonical u32,
  digests recomputed (close intent, token-funds) never caller-supplied;
  delegateCount limb is a floor (≥ activation count), memberCount strict
  (KI-02 ceiling residue; intended 11/16). Legacy digest stubs
  unreachable from the manager.
- **CloseFundingMaterializer (limited-review focus)**: bindManager only
  via rollup, only at a globally finalized head, one manager per
  channel; freeze/unfreeze exact generation; recordPost/rollbackPost
  journal exact; attestSignedHeadBacking verifies then journals exact
  proof id + statement key, processed-send max monotone;
  materializeSignedHead re-derives PIs, requires attestation, finalized
  settled-chain/TFD match, re-hashes manager-reported amounts into the
  verified TFD before crediting (lying-manager bound), one-shot;
  claimLateIncoming (no cross-lane real-proof tests — limited review)
  binds channel, close id, H1, cursor commitment, finalized ext root,
  anchor window, nullifier, finalized-registry token, nonzero
  recipient/amount, cursor advance, atomic escrow debit + manager
  credit; claimLateDeposit (not tested on chain with a real proof —
  limited review) binds channel, shared cursor, finalized ext root,
  anchor window, shared nullifier tree, amount ≤ uint64, depositor from
  PIs, atomic refund credit. Neither lane lets the caller choose
  recipient/token/amount — all PI-derived.
- **BlobKZGVerifier / SafeERC20 / IPinnedMleVerifierV2**: attestation
  journal namespaced by rollup+submission+commitment, conflicting
  attestation reverts, blob count exact (1–2, extra/missing revert),
  commitment binds hashes+root+block+id; SafeERC20 OZ semantics
  (empty return accepted only for code-bearing registered tokens,
  malformed return fails); interface is the whole adapter surface
  parents depend on.

## Candidates examined and killed (pre-draft gate r237, falsifier r300)

No candidate survived to draft; receipt r299 / POE r310 not invoked,
nothing called confirmed.

1. **Late-deposit token not in finalized registry** — by design
   (comment + scope intended behaviour): the deposit only raised rollup
   escrow; `creditChannelExit` underflow-reverts past the per-token
   escrow ceiling, and token/recipient/amount are proof-bound. Killed.
2. **Late-incoming/late-deposit adapter config digests unchecked**
   (constructor checks chain + core only, no distinctness across
   backing/late-incoming/late-deposit, unlike Rollup/SettlementVerifier)
   — this is **KI-09 verbatim** (late-incoming adapter checked at
   deployment only for its pin, not configuration digests). Duplicate;
   also deployer-trusted wiring. Killed at duplicate-check.
3. **Delegate-count floor instead of strict equality** — KI-02 +
   intended behaviour 11/16; claim circuits bound the total. Killed.
4. **Finalize interchangeable submissions / heartbeat root** — root +
   end-height + attested-bytes binding closes it in text. Killed.
5. **Fraud-proof gas steering / unevaluable conviction** — exact-verdict
   rule + starvation classification; residue is KI-11. Killed.
6. **Close ladder / cancel replay grief** — horizon clamp + monotone
   cancel floor bound both; residual one-version-older close is
   intended behaviour 9. Killed.
7. **Manager lying about fund vector** — TFD re-hash in `_materialize`
   bounds credits to the verified vector. Killed.
8. **registerChannel without member signature** — KI-06, and
   deployer-gated at this pin. Killed.

## Duplicate-check KI-01..14

KI-01 exit-kit anchoring rollback, KI-02 delegate ceiling/truncation/
cursor stall, KI-03 zero-amount credit budget/cell overflow/duplicate
sigs, KI-04 MMCS schedule, KI-05 aux_data not proved in-circuit, KI-06
registerChannel consent, KI-07 caller KZG setup (DA only), KI-08 one
operator co-signer keys, KI-09 late-incoming adapter pin-only +
frozen sub-block manual stop, KI-10 docs drift, KI-11 fraudVerdictCompact
gas, KI-12 Merkle domain separation/Poseidon asymmetry, KI-13 issue #35
F-1..F-11, KI-14 co-signer payload allocation (fix PR #39 unmerged) —
none re-reported; candidates 2/3/5/8 above died exactly here. Intended
behaviour 1–19 and out-of-scope 1–17 were treated as kill criteria
throughout.

## Verdict

**Honestly empty for submittable Critical/High/Medium on the assigned
Solidity slice** over the 56-cell accounted denominator (46
tested-negative, 10 unreachable, 0 positive), sweep 0, no PoC run.
This is a closed-slice result, not clean-code proof: the MLE/WHIR
verifier core (incl. the post-review 7/26 Nov changes), Plonky2
circuits, Plonky3 AIRs, BlobKZG evaluation math, and real-proof
late-lane behaviour remain unexamined — exactly the areas the program
flags as limited-review, and where a valid bug would pay full severity.
No draft, no submit (fee credits unknown + runnable PoC required +
deadline 20 Dec 2026 23:00 UTC; any submit needs the user's word).
Recall 43/43, FP 12, crossref 8/8, suite unchanged (no detector/code
touched).
