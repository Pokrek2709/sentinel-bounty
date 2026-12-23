# Brave brave-core audit — r417 (2026-12-23)

Final Brave repo. Clone + sweep of public source under
standing authorization, local lab only; no live hunting,
account, email, submit, or scanner. No git commit/push.

## Scope actually swept

`brave/brave-core` @ `871ce37`, partial clone
(`--filter=blob:none --depth 1`) + sparse checkout of
Brave-owned high-value areas only (paths verified from the
tree listing first): `components/brave_wallet` (729 files /
267,638 lines swept), `brave_ads` (2,095 / 171,731),
`brave_rewards` (516 / 55,376), `brave_vpn` (287 / 43,423),
`brave_shields` (183 / 24,482), `brave_news` (150 / 19,592),
`brave_account` (147 / 16,122), `brave_sync` (25 / 2,693),
`api_request_helper` (10 / 2,585), `browser/brave_ads`
(73 / 10,537), `browser/brave_rewards` (31 / 6,139), plus
top-level `browser/brave_*` files via cone mode.
Total swept: **4,297 files / 631,608 lines** of 64,538 files
in the repo. This is a subset, not the whole repo; Chromium
upstream is out of scope.

## Sweep

27 detectors (r393 pattern, `.cc/.h/.mm/.cpp/.hpp` added):
**116,019 invocations, 517 findings, all false positives**
after triage — insecure-transport 245 (188 in test files;
rest example/doc URLs, `http://brave.com` UI strings and
filter patterns), hardcoded-credential 154 (133 test;
non-test are pref names, example JSON in Rewards OAuth
header comments, wallet parser field names),
rust-unwrap-expect 59 (mostly Shields `to_str().unwrap()`
under a documented UTF-8 guarantee, `engine.rs:158-195`;
guarded unwraps in `brave_news/browser/lib.rs:106,199`),
npm-unsafe-patterns 20 (`===` on account UI fields and the
bundled `solana_web3_script.js`), dangerous-call 18 (regex
`.exec`, Polkadot `system(...)` comments, VPN `exec()`
comment), api-unsafe-patterns 8 (all test),
rust-unchecked-arithmetic 4, tainted-prototype-pollution 3
(WebUI/storybook stores), rust-unsafe-block 3 (cxx bridges
in Shields/Zcash), insecure-crypto 2 (MD5/SHA-1 in the
Solana bundle), rust-transmute 1 (range-checked
`#[repr(u8)]` enum, `polkadot_chain_metadata.rs:348-352`).

## Manual review (tested-negative)

- Wallet key handling: `password_encryptor.cc`
  PBKDF2-HMAC-SHA256, AES-256-GCM-SIV, 32-byte salt, empty
  password rejected; scrypt utils for keystore import.
- Shields scriptlets: custom resources validated by
  `IsValidResource` (ASCII name, `user-` prefix, `.js`
  suffix, `application/javascript` mime,
  `ad_block_custom_resource_provider.cc:42-71`).
- Sync crypto: HKDF-SHA512 + Ed25519 signing + TweetNaCl
  secretbox; seed stored encrypted (`brave_sync_prefs.cc`).
- Rewards: OAuth token endpoints on
  `https://gate3.wallet.brave.com`; credential findings are
  example values in comments.

## Gate and below-gate observations

Candidates passing the r237 gate: **0**. Below gate:
(1) wallet PBKDF2 iterations 310,000
(`password_encryptor.h:25`) vs OWASP's 600,000
recommendation for PBKDF2-HMAC-SHA256 — hardening only,
needs local profile-file access first; (2) Shields FFI
`CxxString::to_str().unwrap()` (`engine.rs:162-214`) panics
if the C++ UTF-8 guarantee breaks — callers pass GURL ASCII,
no attacker non-UTF8 path proven in the subset; (3) sync
crypto key/nonce size checks are `DCHECK`-only
(`crypto.cc` Encrypt/Decrypt/GetNonce), compiled out in
release — real callers are outside the subset, no attacker
input proven to reach them.

Public duplicate check: latest Brave release notes
(v1.101.68, 2026-12-22) list Chromium-upstream CVEs and
HackerOne fixes (element-picker JS rules, Speedreader
origin, wallet origin display); none matches the three
observations above.

## Denominator

8 groups: 5 tested-negative (wallet; rewards+ads; shields;
sync; news/vpn/account/api-request-helper), 3 unreachable
(rest of brave-core outside the sparse subset, Chromium
upstream, live browser/deployment + private duplicates).
Verdict: honestly empty at source level for this high-value
subset; the Brave program overall remains without checkmark.

Metrics unchanged this round (no detector change):
recall 154/154, FP 12, suite 4,151, crossref 8/8,
curriculum 8/8.
