# Aleo audit — round 281 (17 Dec 2026)

User word "Lanjut aleo" 12:44 WIB after Zama r279–r280
honestly empty. Local/read-only only: no login, no
submit, no transaction, no scanner, no X, target code
parsed/read only, never built or run. Recall 43/43,
FP 12, crossref 8/8.

## Program verified live (Immunefi, 17 Dec 2026)

- Live since 4 Dec 2026, last updated 14 Dec 2026.
  Critical $10,000–$30,000, High $5,000–$10,000, no
  Medium/Low tier. Paid USDCx on Aleo within 14 days of
  confirmation; KYC required for payout; OFAC SDN,
  contributors/employees, and participating auditors
  ineligible. Primacy of Rules, responsible publication
  Category 3 (approval required). No explicit safe
  harbor statement found on the program page; automated/
  AI rules not stated beyond "tool or AI output without
  a working PoC is closed". Submit via Immunefi (credit
  fee applies platform-wide; any submit needs the user's
  separate word).
- Assets in scope: snarkVM and snarkOS
  (aleo-labs-protocol). Resources page: code in scope is
  the latest release tag deployed on mainnet, including
  credits.aleo; at relaunch v4.13.1, v5.0.0 entering
  scope on release with consensus activation at height
  24,602,000. The resources page still names the Leo
  compiler (v4.4.6, miscompilation endangering deployed
  funds only), but the Leo asset was removed from scope
  14 Dec 2026 — discrepancy recorded, Leo not audited.
- Impacts in scope only: Critical theft / double spend
  or replay / unauthorized minting / proof soundness
  break / permanent freezing needing hard fork /
  protocol-level private-record exposure or linking /
  permanent chain split ($10,000 flat); High chain split
  or partition / RCE on nodes, provers, sequencers /
  node-state corruption, non-privileged actor only,
  recovery needing coordinated upgrade, restart, or
  manual intervention. Out of scope: all Medium/Low,
  non-release code, REST resource/rate-limit/JWT checks
  (RCE or ledger corruption via REST stays in),
  volumetric DoS, single non-validator crash, prover
  availability, user-program logic errors, Byzantine
  minority or >=1/3 stake, non-production network setups
  (validators accept P2P only from trusted peers, BFT
  only from committee members).
- PoC required for every report: release tag in scope,
  local devnet of at least four validators for network
  impacts, never mainnet or public testnet. Unfixed
  vulnerabilities in prior audit reports are ineligible.

## Pin correction: v5.1.x, not v4.13.1

The resources-page pin is stale. Verified live
17 Dec 2026: snarkOS v5.0.0 released 1 Dec, v5.1.0
9 Dec, v5.1.1 11 Dec 2026 (deadlock patch, rolling
mainnet) at `a5c9da1cf6504a28e0a8f4ba9b7f414d80a8e765`,
keeping snarkVM 5.1.0; snarkVM highest non-rc tag
v5.1.0 at `bb9b59b564ab7da133800a279868e0a9f9529650`
(9 Dec 2026). Mainnet height read-only 17 Dec 05:45 UTC
= 24,997,241, past V23 activation (24,602,000) and V24
(24,951,000). Audit pinned to snarkVM v5.1.0 and
snarkOS v5.1.1, shallow clones, parse/read only.

## snarkVM sweep and manual review

1,424 production .rs files / 304,964 lines (of 1,587
total). Five rust-* detectors: 7,120 invocations,
0 errors, 1,317 findings (unwrap-expect 851,
unchecked-arithmetic 391, unsafe-block 75 — 63 IFMA/ADX
field code + 9 CUDA FFI; transmute/static-mut 0).
Hot-path sampling: verifier-input array-shape false
positives, guarded/commented unwraps, verification
panics caught by `try_vm_runtime` catch_unwind. No
finding survived as a reachable Critical/High class.

Manual: credits.aleo read in full (transfer, bond,
unbond, claim, fee, split, join, upgrade) — no theft,
double-spend, or mint path. New V24 surface
`aleo_protocol_controls.aleo/submit_votes` deployment
freeze: exact committee-list quorum, circuit signature,
nonce/expires/network binding, speculate/check_speculate
enforcement — no bypass found. `check_transaction`,
`check_fee`, `verify_execution`: serial-number uniqueness
and related checks sound; partially-verified cache bound
to checksum+edition+version; pre-accepted transactions
gated to testnet only; fee binding sound. Lead that
cycle `upgrade` drains the 4M migration pool killed by
the inclusion circuit (record input must be at or below
inclusion height) plus the multi-transition ban.

## snarkOS sweep and manual review

200 production .rs files / 76,334 lines including inline
test modules. Five rust-* detectors: 1,000 invocations,
0 errors, 344 findings (unwrap 316, unchecked-arith 20,
unsafe 8, transmute/static-mut 0); production-only 200:
unsafe 8/8 parking_lot forwarding in
`utilities/src/locks/counted.rs`, unchecked mostly
pattern false positives or context-guarded, unwrap
concentrated in logger/constants/initialization/
test helpers. No panic/unwrap reachable from a
non-privileged peer.

Manual: BFT gateway committee-gated with Noise signature
binding; proposal author is the authenticated peer,
committee_id/timestamp/transmissions checked; equivocation
held by a monotonic signed-proposals cache persisted
before signature release (restart-safe); duplicate
author-round certificates rejected, quorum N-f and
committee lookback on every commit path. Trap checked:
`check_incoming_certificate` checks only the signer set
and snarkVM `signers()` is lazy without verification —
quorum forgery dies because peer deserialization uses
checked `read_le`, which verifies signatures over the
batch_id; no `read_le_unchecked` certificate path exists
in snarkOS. Consensus, BFT sync, and block sync all run
`check_next_block`/`check_block_subdag` before advancing
(dev-committee-override exception is out of scope).
Observation: CDN sync advances without check plus
unchecked read, but snarkVM documents it as a
trusted source with default HTTPS aleolabs — privilege
gate fails, recorded, not proposed. P2P router: per-type
codec caps and excluded IDs before deserialization, rate
limits, responses only when requested, IDs match content,
relay bytes normalized. REST: only 3 JWT routes
(`db_backup` write path behind JWT); unauthenticated
broadcast/view read-only and validated, no RCE or ledger
corruption. Post-handshake Noise plaintext recorded as a
design observation (critical events are signed; the rest
is MITM/DoS class).

## Duplicate map and verdict

Prior audits: Trail of Bits 2022/2023 (31 issues),
zkSecurity 2023, NCC Group 2023/2024 (snarkOS 11
findings incl. 1 High crafted-certificate, fixed;
snarkVM panic/validation classes), Sherlock ARC-41
credits contest 2H+2M — split fee-free DoS (H-1/H-2),
`delegated[]` not cleared (M-1), partial unbond shared
withdraw (M-2) all still present by design, therefore
known/unfixed and ineligible. The 2024 inflation
incident and 2026 proof-forgery are patched. Five
snarkVM candidates and the snarkOS candidates considered
all died at the r237 pre-draft gate (not reachable,
duplicate, or guarded). Honestly empty: no candidate,
no PoC, no draft, no submit.

## Honest remainder

Out of Sentinel's method and not pretended audited: ZK
soundness, circuit and field arithmetic, SRS, formal BFT
proof, full compiled freeze-program equivalence vs Leo,
dynamic-dispatch opcode semantics and record translation,
full ledger storage/puzzle. Aleo is parked at the
reachable surface; the program's Critical/High-only
impact list sits almost entirely in that unreachable
core, which is the honest structural limit of this round.
