# Maxy SDK audit — round 230 (2026-12-14)

Local audit of the Maxy SDK, in scope explicitly ("the settlers, the verifier,
the Solana program, the HTTP API and the SDK", maxy.co/docs/audits-and-bug-bounty,
verified 2026-12-14). No live API calls, no funds, no transactions. Five
findings were PoC-confirmed locally and submitted; the rest of the surface was
read and is recorded below with verdicts.

## Target and integrity

- TypeScript `maxy-labs` 1.1.25 (npm, published 2026-12-13): tarball
  sha256 `a0b1c20ec1c3eb0029481957f58f163b4ac42e7237b7714752bdde1f8d6c7cda`,
  matching the npm registry sha1/sha512 integrity and the signed
  `https://maxy.co/sdk/SHA256SUMS`. The SSH signature verifies against the
  ed25519 key whose fingerprint `SHA256:TYUfXuFNZbCUxy2c0P3mWnJjZhpEurFU0ZkuSJgAxfo`
  is printed in the package REPRODUCE.md (namespace `maxy-sdk`).
- Python `maxy-labs` 1.1.25 (PyPI sdist, 60,566 B): sha256
  `c4ac3f3c9c9effe823a3938afdaef05186b4918c78faed9adeaf256dca62573e`, matching
  PyPI and the same signed SHA256SUMS.
- Source extracted from `dist/*.js.map` sourcesContent plus `dist/sources.json`
  without running any install script: 165 TypeScript files, 41,032 lines.
  Python: 6 modules, 3,317 lines. PoC dependencies installed locally at the
  package's own pinned majors; the package's scripts were not run.

## Findings submitted (all HTTP 201)

1. **High — two-leg sell floor.** `checkSellQuote` derives the payout floor
   from answer-supplied `legs.escrow.toAmountMin` and only checks the bridge
   leg's claimed delivery; no conversion between settler coin and payout coin,
   no bridge enforcement before the deposit is shown. PoC: 1,000,000 sats,
   shown payout 1,000 USDC, signed settlement 1,000,000 wei accepted.
   `src/core/verifySell.ts:185-208`. Reference
   `80caf398-0820-4b70-b211-795e88799d50` (a first POST attempt's response was
   cut while reading; that attempt may also be recorded server-side).
2. **High — one-leg token buy placed as two legs.** Approval spender allowlist
   always includes the LI.FI Diamond; a placed answer with a LI.FI leg plus a
   zero-value escrow is accepted for a one-leg quote, and the flow's legMin
   bound passes at 1 wei. PoC: 1,000 USDC leg, minAmountOut 1, accepted.
   `src/core/verify.ts:288,507-512`, `src/core/flowEvm.ts:124-126`. Reference
   `46dd8ba8-d3e9-48f8-af85-731abeaa383c`.
3. **High — BTC-to-SOL raw transaction handover.** The fill is accepted from
   the market maker's TAKEN answer with no on-chain escrow read anywhere in
   the path; `buildStage` sends the signed raw BTC transaction to the market
   maker before the lock is signed or proven. PoC with mocked fetch: plan
   accepted, one request carrying `raw_tx_hex`, no RPC read.
   `src/services/solanaV2/btcToSolCore.ts:429-437,640-662`. Reference
   `2d7184bd-4efd-489a-a377-31374d0b2778`.
4. **Low — Python models repr leak.** `Maxy(models=True)` answers are pydantic
   models with default repr; secret keys and webhook secrets print in full,
   bypassing `Answer` masking. PoC with mock transport: models=False redacts,
   models=True leaks. `maxy/client.py:182-184,284-298`, `maxy/models.py:21-24`.
   Reference `d88ae020-90f2-4ecc-a4f2-6a0fc12d4e0c`.
5. **Low — deposit allowlist.** `checkBtcDepositAddress` without pins accepts
   retired custody addresses and the single-key payer wallet for any order,
   with no order binding; the comments and changelog limit retired addresses
   to "orders that named them" and list the single-key wallet as payer, not
   deposit destination. No internal caller found; exported guard only.
   `src/lib/security/mmAllowlist.ts:24-30,60-62,95-98`. Reference
   `05426093-e28c-4a80-b28a-b5567b824724`.

Drafts, PoC scripts and receipts: `~/workspace/sentinel-bounty/r230-work/`
(outside the repo). Each draft: prose at most 600 words, banned phrases 0
hits searched mechanically, severity quoting the program table, duplicate
check listed, Not checked section present. Checklist 13/13 per report
(item 13 not applicable; the annotation tool was not run).

## Read and not submitted

- EVM buy/sell bindings otherwise: intent domain/type/fields pinned, Permit2
  spender/amount/witness bound, partner fee bound, decimals never from the
  answer, escrow calldata word-for-word, sell escrow read on chain. Weak
  candidates recorded, not submitted: second buy Intent payload when
  `order.intent` is omitted; `amount` and `receive` both optional; sell
  deposit `expiresAt` not bound to the on-chain deadline.
- Solana: deposit fill checks (fee payer, one fill, offer read on chain,
  amount/sats bounds) and swap-direct pins read clean within their stated
  bounds. Weak/residual: quote message does not bind mint/expiry; some fill
  account/flag fields rely on program constraints (program not audited);
  BTC fee rate uncapped on the BTC-to-SOL path; return-address memo not bound
  to the payer on the swap path; attestation order binding optional and
  `config.attestSigners` not wired to the exported check.
- CLI wallet storage: scrypt N=2^17 + AES-256-GCM, 0600 via mkdtemp+wx+rename,
  Keychain via stdin, plaintext only explicit opt-in. Webhook HMAC, host
  pinning and redirect handling read clean apart from weak hardening notes
  (redirect followed for unsigned-header POSTs, SIWE field validation,
  settings tmp file, double-dot local names without a resolver).
- Python: redirect never followed, key only in header, webhook verify sound,
  retry/idempotency sound, units integer-only. The documented "Python client
  does not check signing payloads" behavior was not reported. Weak notes:
  `http://*.test` treated as local, malformed rate-limit headers raise
  untyped errors, `unsubscribeToken` missing from the masking field list
  (folded into finding 4's family, not submitted separately).

## Scope-completeness checklist

- **Deployed bytecode vs source** — not applicable; SDK package verified by
  registry integrity plus signed SHA256SUMS (above). The dist JavaScript was
  not rebuilt byte-for-byte; source came from the package's own sourcemaps.
- **Test files swept** — no detector sweep this round (manual audit). Python
  tests read where they bear on a finding (masking, hosts, idempotency,
  retries, webhooks, units). No detector invocations, so no errored
  invocations.
- **Read-only on-chain reads** — none. No RPC, explorer or API call was made;
  registry and checksum files only.
- **Off-chain boundary** — HTTP API behavior, Solana program constraints,
  market-maker server behavior and LI.FI execution left out; each submitted
  report states its own Not checked boundary.

Kill switch `active: false` at round start. Recall 40/40, FP 11, unchanged
(no detector change this round).
