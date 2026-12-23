# Brave docs/config/list audit — r415 (2026-12-23)

Batch r412–r415 (docs/config/list repos, denominator-focused).
Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab and was read as text only; no live
hunting, account, email, submit, or scanner.

## Repos chosen

- `brave/brave-wallet-docs` @ `6f82a38` (2026-12-11) —
  Docusaurus wallet docs, 73 files (6 JS src/config files).
- `brave/brave-ads-docs` @ `a5490cf` (2026-12-17) —
  Docusaurus ads docs, 73 files (5 JS/TS files).
- `brave-intl/basic-attention-token-crowdsale` @ `45500d7`
  (2024-03-08) — 2017 whitepaper + crowdsale contracts,
  33 files (4 `.sol`, 231 lines).

## Method and results

Detector sweep: 27 detectors over the docs JS/TS plus 25
Solidity detectors over the `.sol` files: **397 invocations,
4 findings, all false positives** — hardcoded-credential is
the public Algolia search-only key commented "safe to
commit" (`docusaurus.config.ts:11-12`); npm-unsafe-patterns
+ 2 dangerous-call are `scripts/start-https.js`, a local dev
script with fixed command strings and `__dirname` paths.
Manual check: no other secret patterns; no
innerHTML/dangerouslySetInnerHTML/eval in either docs src;
wallet components only call `eth_requestAccounts` and
`wallet_addEthereumChain` on user click. Contracts:
finalize is locked to `ethFundDeposit`, refund zeroes the
balance before sending and rejects `batFundDeposit`, and
BATSafe unlock zeroes the allocation before transfer.

Below-gate observation (1): brave-wallet-docs gh-pages runs
on `pull_request` with job-level `contents: write` plus
`npm install`/`npm run build` — deploy stays gated to
`refs/heads/main`, fork-PR tokens are downgraded read-only,
and same-repo authors are already trusted; build/deploy
permissions are simply not split. Public duplicate check:
OpenZeppelin's 2017 crowdsale audit severe finding (unfair
refund) is fixed, and the fix is present in this source
(`contracts/BAToken.sol:82`); no advisory matches either
docs repo. 0 candidates above the r237 gate.

## Denominator

8 groups: 5 tested-negative (wallet-docs src + workflow;
ads-docs src + workflow; crowdsale contracts; detector
sweep + manual secret check; public duplicate check),
3 unreachable (live wallet-docs/ads-help sites and deployed
contract on-chain state; brave-core/browser/wallet surface;
private duplicate status). Honestly empty at source/docs
level for the three repos audited; the Brave program as a
whole is not honestly empty, so no checkmark. No draft,
email, or submit.
