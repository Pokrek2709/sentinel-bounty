# Non-EVM PoC lab (round 267, 2026-12-16)

Gap-closure sequence r266–r271, local lab only, no submit, no live
target.

## Gap

EVM findings get an anvil/Foundry PoC; non-EVM surfaces got parse
and manual review (Solana NTT r264, Sui NTT r265) plus one pinned
Solana model (r238). There was no executable scenario pattern for
authority/replay claims on Solana or Sui, so reachability there was
argued in prose.

## What was built

`lab/non-evm-poc-lab.js` on top of the r238 harness
(`src/analysis/solana-logic-harness.js`). Every scenario is a
vulnerable fixture and a safe twin differing by exactly one guard,
run through the identical attack sequence — the counterfactual
control r238 requires, made structural:

- Solana redeem-replay: consumed-VAA guard; double redeem mints
  past the locked amount in the vulnerable twin, blocked in the
  safe twin.
- Solana authority-takeover: admin-signer guard on
  setMintAuthority; attacker moves mint authority only without it.
- Sui release-replay: inbox-digest guard behind AdminCap; replay
  releases twice only without it.
- Sui threshold-duplicate-vote: distinct-transceiver counting;
  one transceiver voting twice releases only when duplicates count.

Each safe twin also passes a bounded BFS search (depth 4 over the
attack steps) with no violation found. A scenario counts only when
vulnerable = invariant-violated AND safe = not-reachable AND search
finds nothing; measured 4/4 discriminating, deterministic.

## Limits

Pinned state-machine models, not on-chain PoCs: no Anchor/Sui
toolchain runs in this VM, and the lab cannot prove account
validation, CPI behaviour, or Move object ownership. A real round
re-pins each guard to target source file:line and still needs a
real PoC before any submit that requires one. Recall 43/43, FP 12
unchanged.
