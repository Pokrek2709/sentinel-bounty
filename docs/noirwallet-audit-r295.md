# Capability report r295 — NoirWallet audit (17 Dec 2026)

User ordered NoirWallet + Metric 17 Dec 2026; this round is
NoirWallet only. Local/read-only only: no submit, fee, login,
account, transaction, scanner, X, extension install, commit.
Detail: `r295-work/audit-notes.md`.

## Verified program

HackenProof official page read in full 17 Dec 2026. Scope
(Critical max): Chrome extension frontend/Background/
Offscreen/storage/authorization; Rust/WASM Zcash core
(accounts, keys, tx construction, signing, sync); dApp SDK
(`packages/sdk`); zcash-wallet-adapter (WalletConnect);
legacy noir-wallet-sdk (archived, listed versions only);
WASM integration/`wasm-package.lock.json`. Only supported
production/Beta/published versions eligible; websites,
backend, experimental branches excluded; public-source flaw
alone insufficient without eligible-build evidence.
Rewards USDC: Critical $2,000–5,000, High $500–2,000,
Medium $100–500, Low $100, no aggregate cap disclosed.
Known excluded: BlockSec Jun 2026 WASM #10 broadcast error
handling + #12 recovery-start-date balance sync (Low,
unresolved). Safe harbor partial/conditional: no legal
action solely for compliant in-scope good-faith research,
third-party/out-of-scope activity uncovered. Automated/AI
findings accepted only with reproducible evidence; isolated
testing only, own accounts/assets. Submit private via
HackenProof, PoC required, coordinated disclosure, SLA
10/30/90/180 business days, fee refunded if duplicate/valid.
Sidebar terms not in official text fetch, corroborated via
bugbounty.fyi copy 16 Dec: launched 13 Nov 2026, fee $5,
KYC required, reputation 50, submissions 238 (r291: 236),
$0 paid — second-hand, honestly not directly verified.

## Work

Clone failed execution-risk check (timed out): sweep/PoC/
diff NOT run (0 invocations), no target code executed, no
code-level audit claimed. Manual text review: official
program, noir-wallet main `20977d8` README + AGENTS.md
architecture, provider API docs, zcash-wallet-wasm main
`eec741e` README/PRIVACY/SECURITY, zcash-wallet-adapter
main `785fd3f` README (WalletConnect contract 2026-11-10,
published 0.2.5). Surface checklist (extension/SDK/adapter/
core/docs/deploy), actor×capability map (malicious site,
fake provider, local profile attacker, malicious RPC/CDN/
indexer, authorized dApp, WalletConnect peer), chain-dig
on exportViewingKey, official auto-reconnect, silent reads,
signMessage modes, NOIR_WC_PAIR postMessage, WASM network
boundary. Duplicate check: BlockSec #10/#12 excluded;
Token Wrap Dec 2026 audit existence only (findings unread);
public independent audit 18 Nov 2026 (21 findings, no
Critical, signing boundary held) already disclosed F1
legacy PBKDF2-100k envelope vs Argon2id vault, F2 fake
`window.noirwallet` shape-only acceptance, F3 hardcoded
auto-connect disclosing all accounts, F4 unencrypted Zcash
IndexedDB/UFVK — every candidate class found here is that
record, documented-intended behaviour, or self-documented
WASM host boundary (http CDN, unsigned manifest, unbounded
buffer, zero-indexer HTTP). Pre-draft gate r237: nothing
survived; no reachable sequence pinned in current code.

## Verdict

Honestly empty, no candidate/draft/submit. Informational
observations only: UFVK retained by site after disconnect
(per-export approval documented), official-app auto-
reconnect while unlocked, WASM PRIVACY.md network-boundary
caveats, broad all-sites content script + clipboardRead
(tracker-sourced). Smell 30 watchlist proven directionally:
real surface and real prior Highs, but crowded (238
submissions, $0), $5 fee + KYC + reputation 50, partial
safe harbor, and duplicate record kill expected value for
a text-only round. Remainder: code-level keyring/content-
script/SDK read at current pins, F1–F4 fix status, Token
Wrap audit text, deployed v2.2.1 vs main correspondence.
