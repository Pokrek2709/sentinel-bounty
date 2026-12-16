# Superstate remainder — round 277 (17 Dec 2026)

User word "Lanjut" 02:05 WIB after r276. Read-only/public
only: no active probing, no mainnet testing, no account, no
email/submit. Default report email on file:
muhammadfaizalazmi@gmail.com (unused).

## Rules verbatim (docs.superstate.com/investors/security)

Scope: "This program covers Superstate's smart contracts,
superstate.co, and related Superstate-operated infrastructure.
Third-party services and platforms are out of scope."
Safe harbor: "Extend Safe Harbor protection for your
vulnerability research related to this policy" and research in
full compliance is authorized under the CFAA, exempt from DMCA
circumvention claims, and lawful/good faith.
AI: "If leveraging AI/LLMs to assist in the testing process,
please keep a human in the loop and monitor all agent activity.
We will treat excessive noise as malicious."
PoC: local fork/testnet only, "Do not test against or exploit
live mainnet contracts"; own test accounts only; identity
verification and sanctions screening at payout.

## Deployed enumeration (official address list, read-only)

Official list: docs.superstate.com/investors/smart-contracts.
Ethereum (chainId 1): AllowlistV3 proxy 0x02f1...38e5 impl
0x2f67d98b, AllowlistV4 proxy 0xBcBC...8D1f impl 0x2151706c,
RedemptionIdle impl 0x8efba8af, USTB impl 0xb3ac55dd, USCC impl
0x7e906c00, VBDC impl 0xb796cb3c, IROXX admin 0xaa7d1571,
APRIME admin 0x288b5a78; token paused() = false where read.
Owners are distinct EOAs (code length 0 where read): allowlist
0x7747...eb2fe, USTB 0xad30...ca83, USCC 0x8abc...bdd1, VBDC
0x4fa8...d871, IROXX 0x9dd2...5368, APRIME 0xbe65...04e,
RedemptionIdle 0x8cf4...0765, oracle 0x4b1d...395.
ProxyAdmin owners are likewise single EOAs (allowlist admins
owned by the allowlist owner; USCC/VBDC/IROXX/APRIME admins by
0x62ad..., 0x3155..., 0x2f7d..., 0x7ea3... respectively).
Plume (chainId 0x18232): AllowlistV4 owner same 0x7747...,
USTB owner same 0xad30..., USCC owner same 0x8abc....
Base (chainId 0x2105): CUSHY owner 0xb6c7...731, impl
0xaa9f8233. Tempo APRIME listed officially, not enumerated
this round (no public RPC verified) — unverified, not clean.
Governance verdict (r254): informational. Docs claim only a
"Superstate Admin Address" with Turnkey-facilitated keys; no
multisig/timelock claim exists, so EOA control contradicts
nothing (r255 claim-vs-live: no contradiction). Some reads
dropped on the public RPC (incomplete reads); every value
above is a completed read, gaps are not filled by inference.

## Solana Token-2022

Official mints read via public RPC (slot 482314790): USTB
CCz3...Vcjo2, USCC BTRR...UCaK, CUSHY HSWt...ziP, APRIME
9qmg...6UNLe, FWDI 7GzQ...yQf9 — all spl-token-2022, extensions
defaultAccountState=frozen, permanentDelegate, metadataPointer,
scaledUiAmountConfig, tokenMetadata, matching the documented
design. Freeze authority and permanent delegate are the
Superstate allowlist program 2Yq4...QpM7x for every mint;
mint authorities are distinct per fund. Allowlist program
HFkK...RtfA is executable under BPFLoaderUpgradeable, i.e.
upgradeable; upgrade authority not read this round.
No public program source: the superstateinc GitHub org lists
only ustb, onchain-redemptions, request-with-api-key, ERCs,
litesvm, icons. Rust/TS SDKs are interface-only
(superstate-allowlist-interface, @superstateinc/allowlist).
Program logic therefore not auditable locally; configuration
matches documentation, nothing more is claimed.

## Web/infrastructure and relayer

superstate.co public read: marketing/FundOS page, no finding
surface assessed beyond that read; no probing, no account.
Book-entry/bridge relayer: no public source in the org;
documented behaviour only (bridge burns source-chain tokens,
bridgeToBookEntry converts to book-entry, setAllowedWithSignature
relayer-submittable with owner signature). Runtime behaviour
not assessed.

## Duplicate check and verdict

Duplicate map unchanged from r276: 13 prior audits including
0xMacro A-7 Solana AllowList and Zellic Feb 2026; no candidate
arose, pre-draft gate not reached, no PoC/draft/email.
Honestly empty on every accessible remainder surface.
Not assessed: Tempo deployment, Allowlist program upgrade
authority and logic, deployed post-Apr-2025 EVM source (not
public), web app beyond public read, relayer runtime.
Superstate parked; reopen only on user word or fresh surface.
