# Zama audit — round 279 (17 Dec 2026)

User word "Gas zama" 12:23 WIB. Local/read-only only: no
login, no submit, no transaction, no scanner, no X. Recall
43/43, FP 12, crossref 8/8.

## Program verified live (Immunefi)

Live 8 Dec 2026 (assets added 26/30 Nov), Primacy of Rules
all severities, paid cUSDC on Ethereum. Critical
$25,000–$250,000, High $2,000–$25,000, Medium flat $2,000,
Low flat $1,000. Scenario table: unauthorized
decryption/handle-use and forged result/input/takeover
$250,000 ($100,000 with precondition); permanent brick
$50,000/$25,000; protocol DoS/freezing >= 24h
$10,000/$5,000; other High $25,000/$10,000. Funds impact =
10% of funds affected; wrapper theft/freezing paid only as
funds impact unless the PoC also proves host/decryption
impact. Runnable PoC required all severities, local
fork/forge-fhevm only, never mainnet/testnet/live KMS.
KYC required for payout (eligibility/OFAC detail not
extracted from the Zama page). No explicit safe harbor
found on the Zama page. No explicit AI ban; automated
testing with significant traffic and mainnet testing are
banned. Submit is not free: Immunefi credits since
24 Mar 2026 (1 credit = $1, refunded as credit if valid);
per-report fee not published. Any submit needs the user's
separate word.

## Scope

Ethereum mainnet only, 9 host assets: ACL, KMSVerifier,
InputVerifier, FHEVMExecutor, KMSGeneration, HCULimit,
ProtocolConfig, PauserSet (non-proxy), Registry — plus
valid wrappers in the registry on 4 registered
implementations. Off-chain (coprocessor/KMS/relayer/
Gateway), TFHE/ZKPoK cryptography, other chains, and other
FHEVM applications are out of scope. The Rust FHE core is
outside the program; the in-scope surface is Solidity
(fhEVM host + wrappers), which Sentinel can reach.

Governance: UUPS upgraded by the Protocol DAO except
PauserSet. ACL/Registry owner is the Protocol DAO contract;
multisig threshold not directly verified. No timelock
proven public. Initializer versions on-chain all equal the
source REINITIALIZER_VERSION (ACL 6, KMSVerifier 5,
InputVerifier 3, Executor 7, KMSGeneration 3, HCU 6,
ProtocolConfig 3, Registry 1) — public reinitialize is
consumed.

Registry enumeration (read-only RPC, block 26,647,972):
33 pairs, all valid on in-scope implementations
(9 + 17 + 6 + 1 hookless); cUSDC is pair #0.

## Source and sweep

Host source zama-ai/zama-protocol at deployed pin
2ad083c3 (diff pin..HEAD over contracts/ empty). Wrapper/
registry repo tags not mappable from public pages (not
guessed); Sourcify verified source fetched for all five
in-scope implementations (registry, wrapper v3.0.0 x2,
v3.1.0, hookless v3.1.0); v3.0.0 vs v3.1.0 diff is
formatting only.

Sentinel sweep: 46 unique own-code files, 17,737 lines,
25 detectors, 1,150 invocations, 25 findings, 0 errors —
all false positives: 3 PauserSet onlyACLOwner, 20
weak-randomness seed/handle by design (out of scope per
program rules), 2 Impl.verify delegating to verifyInput.

## Manual review

Full: ACL (675), KMSVerifier (426), InputVerifier (553),
PauserSet (70), ConfidentialWrapper (504),
ERC7984ERC20Wrapper (305), registry core (234). Directed:
ProtocolConfig ~700/1,130, KMSGeneration ~600/937,
FHEVMExecutor ~500/1,281, HCULimit ~350/2,147.

ACL/delegation/transient allowance, KMS+Input
signature/threshold/context verification, input binding +
proof cache, keygen/epoch quorum, UUPS, HCU
per-tx/depth/per-block, wrapper accounting/denylist/
finalize — clean. Classes from the 7 prior audits (Trail
of Bits host Aug 2025; BurraSec wrappers Apr/Sep/Aug 2026;
OpenZeppelin diff v0.13.0/v0.11.0/v0.12.1 — HCU, denylist,
context pinning, scalar DoS, vote counter, response
context, transient) appear fixed at the deployed pin; no
new unprivileged variant found.

## Verdict

Honestly empty. No candidate passed the r237 pre-draft
gate (reachable sequence pinned + duplicate-check +
verdict); no PoC, no draft, no submit.

Remainder: HCU per-op cost table, generated FHE.sol
(~9,959 lines, outside sweep, recorded), full interfaces,
ERC7984Upgradeable at grep level; off-chain/cryptography
out of program scope; private known-issue risk invisible.
