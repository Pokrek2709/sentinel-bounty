# Keeper Wallet audit — round 318 (18 Dec 2026)

User word 18 Dec 2026 09:45 WIB. Local/read-only only: no live
hunting, account, transaction, scanner, submit, or email.

## Program verified verbatim (keeperwallet.com/bug-bounty, 18 Dec)

- Scope: "submit vulnerabilities to Keeper about Keeper products
  and services"; third-party services excluded; host-environment
  faults generally out of scope.
- Top $0–30,000: "Reliable loss of funds or confidential data with
  no or little user interaction." Medium $0–3,000, Low $0–200,
  beta +25%. Rewards discretionary, final.
- Submit by email to the address on the official page. No fee,
  deposit, enroll, or capital required; safe harbor and
  automated/AI rules not stated. Prohibited: accessing another
  account without written consent, brute-force/DoS/social
  engineering causing disruption, public disclosure.
- Smell score r282: 37 watchlist (ceiling 82, confidence 0,55;
  audit none-published, major rebrand/multichain change Sep 2026,
  $30k low crowd; program age/team/TVL/config unknown omitted).

## Surface audited

tonkeeper/tonkeeper-web monorepo (web, extension, desktop,
mobile, TWA; 4,203 TS/TSX files), text review only — clone failed
execution-risk check, so no code/git/package commands ran inside
it; sweep/PoC 0 invocations, honestly. Three parallel passes:
vault/keys/signing/entropy, TON Connect/dApp bridge, extension
messaging/deeplink/XSS/Electron.

Coverage r308: 56 cells (7 assets x 8 domains), tested-negative
41, unreachable 15 (mobile native Android plugin absent from
repo, backend multichain authorization, runtime Chrome iframe/
tabs.create behavior, external crypto libraries), positive
confirmed 0. Detail: r318-work/coverage-r318.json (workspace).

## Candidates — all below the confirmed gate

None passed pre-draft r237 + receipt r299 + falsifier r300 +
POE r310: no PoC was run (execution-risk + no runtime), and
duplicate status against Keeper's private reports is unknowable.
No draft, no submit.

1. Mobile TON Connect response routing (strongest, Medium-class
   mechanism): injected handler overwrites the pending resolver
   and rejects the previous request
   (TonConnectSubscription.tsx:43-53) while onTransaction throws
   "Request already in progress" (:91-102), so the old prompt
   stays displayed but approval resolves the new request with the
   old response (:150-161). Reachable sequence needs two
   connected origins/tabs concurrently; payload signed is the one
   displayed, so impact is double-payment on retry + BOC/signData
   leak to the second origin, not unauthorized signing. Native
   per-tab serialization unverified — falsifier open.
2. Extension EVM opaque origin: content script all_frames incl.
   file://, origin "null" persisted as a shared connection key
   (manifest.json; content.ts:62-67; evmService.ts:78-103);
   any sandboxed iframe/file page inherits eth_accounts and the
   signing gate after one approval. TON path blocked by manifest
   origin check; EVM signing still prompts. Runtime injection
   into sandboxed iframes unverified.
3. Mobile PIN model: 4-digit passcode, unsalted SHA-256 hash in
   regular storage, no lockout (base-keychain-service.ts:12-15,
   119-140; EnterPasscodeModal.tsx:10), mnemonic plaintext in
   Keychain behind a JS gate (apps/mobile/src/libs/keychain.ts:
   17-42). Needs unlocked device/physical access; desktop
   already closed this exact model (sealed key + rate limit).
4. walletAuthKey + device private key + refresh token plaintext
   in regular storage, deterministic and unrotatable
   (account.ts:760-768; walletAuthService.ts:52,92-101;
   deviceAuthService.ts:63-73). Hardened path disjoint from
   spending; storage read already exposes the encrypted vault.
5. Legacy vault v1: SHA-256(password) as AES key, no salt/KDF,
   min password 6 (cryptoService.ts:93-110;
   passwordService.ts:117-121); upgrades on first unlock, so
   dormant/leaked v1 vaults stay weak. v2 is PBKDF2 600k +
   AES-256-GCM, correct.
6. Low/design: popup substitution/spam without gesture or rate
   limit (Notifications.tsx:66-79); background port sender not
   validated (other extensions only; fake approve cannot move
   funds, signing happens in UI); openPage reject without return
   (appSdk.ts:25-38); deeplink dapp/ opens arbitrary URL;
   battery/gasless variant divergence auto-preselected;
   signData cell/binary blind signing with disclaimer;
   perps key cached in memory without expiry.

## Clean areas (text-verified)

Vault v2 and desktop sealed keychain (one-time scoped
authorization, exponential rate limit, Electron sandbox +
navigation lock); mnemonic entropy from standard libraries;
hardened derivation paths; content-script origin checks both
directions; manifest-origin binding for TON connect; tx/signData
require existing connection + from/network checks; display and
send use the same estimated variant; HTTP bridge NaCl AEAD with
session binding and dedup; zero dangerouslySetInnerHTML/
innerHTML/eval in apps+packages; no open redirect; migration
handoff origin-pinned with nonce. Duplicate check: public
signData manifest-spoofing fix shipped in 4.7.0 (May 2026) —
that class is closed in current code; no published independent
audit found.

## Verdict

Honestly empty for submit-ready findings over the accounted
denominator — not proof the wallet is clean. Candidate 1 is the
only one worth a manual two-tab PoC on a real device before any
report decision; that needs the user's word and a device.
Recall 43/43, FP 12, suite unchanged (3,844).
