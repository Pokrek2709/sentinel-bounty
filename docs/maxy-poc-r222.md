# Maxy candidates 1 + 3 — local PoC confirmation and drafts (round 222)

PoC round, on the user word 14 Des 2026 06:35 WIB ("PoC lokal
kandidat 1 + 3, lalu draft"), following the round-219 Maxy audit
(`docs/maxy-audit-r219.md`). Local lab only: every contract
deployed fresh inside Foundry tests against the Sourcify-verified
sources, unmodified. No transaction was sent, no live contract
was touched beyond the round-219 read-only reads, the
`POST /security-reports` endpoint was not called, and nothing was
submitted. Drafts stop at ready-to-paste, waiting on the user
word.

## Candidate 1 — first retarget boundary after the seed: CONFIRMED

`test/MaxyRetargetBoundary.t.sol`, 3 tests, all passing, rerun
from a clean zip extraction (5/5 across both files):

- `testEscrowReleasedAgainstFabricatedPaymentAtFirstBoundary` —
  verifier seeded off-boundary at 4030, honest header at 4031,
  10,000 USDC BUY escrow opened and committed, boundary 4032
  appended by the attacker with `nBits 0x2100ffff` (exponent 33,
  target `type(uint256).max`, `BitcoinVerifier.sol:672-680`) and
  a Merkle root committing only to a fabricated payment
  transaction carrying the payment output and the BUY identifier
  output. `_validateRegularHeader` (`:762-779`) performs no
  `nBits` check on a boundary without retarget history
  (`_hasRetargetHistory`, `:742-745`; single-header seed, `:619`).
  Eight trivial successors bury the forged block past
  `MAX_REORG_DEPTH = 7` (`:85`), and `fillIntentWithFeeToken`
  releases the full 10,000 USDC to the attacker plus the bond
  refund. The maker receives nothing.
- `testTrivialBitsRejectedOffBoundary` — control: the same
  trivial-`nBits` header at height 4031 reverts; the hole is
  specific to the boundary-without-history path.
- `testDifficultyPathUnavailableWithoutHistory` — the intended
  `updateHeaderWithDifficultyValidation` reverts at the first
  boundary because the epoch-start header was never stored
  (`_validateRetargetHeader`, `:788`), so the unchecked path is
  the only way that block can be appended.

Severity, honest: Critical mechanism by the program's own
example ("a payment proof accepted without the Bitcoin
payment"), currently latent — round-219 read-only reads verified
all five live chains already past their first boundary with the
genuine header stored. Draft claims Critical mechanism with the
timing fact stated, not live exploitability.

## Candidate 3 — bond not normalised to the bond token: CONFIRMED

`test/MaxyBondNormalization.t.sol`, 2 tests, all passing:

- `testNativeBondIsNegligibleForUsdcSettlement` — live allowlist
  shape (USDC settlement allowed, native bond allowed, as read
  on Base/Arbitrum in round 219): 10,000 USDC settlement at the
  signed 100 bps bond collects exactly 100,000,000 wei
  (`bondAmount` in settlement units,
  `BitcoinIntentIntakeLib.sol:562`, collected unconverted,
  `:597-604`). Cancel reverts while committed; after the Bitcoin
  deadline, `slashExpired` returns principal plus 50,000,000 wei
  compensation to the maker; filler total loss 100,000,000 wei.
- `testUsdcBondCollectsFullOnePercent` — control: USDC bond
  token collects 100 USDC, the signed 1%.

Severity, honest: Medium claimed. Principal returns and the
lock lasts only the signed window, so it is not the program's
High freezing case; the Medium examples do not cover it. The
loss is the signed-for compensation on every commitment where
the filler picks a differently-scaled bond token.

## Artifacts (outside the repo, `~/workspace/sentinel-bounty/r222-work/`)

- `maxy-poc.zip` — verified sources unmodified under `src/`,
  lab harness and both test files under `test/`, README with
  verbatim run steps; clean-extraction rerun 5/5 (forge 1.9.0,
  solc 0.8.24 pinned).
- `maxy-finding-1-retarget-boundary-draft.md`,
  `maxy-finding-3-bond-normalization-draft.md` — submission
  drafts per the Track C standard v2 (severity quoting the
  program table read live 14 Dec 2026, pinned lines, duplicate
  check listed, Not checked section, prose within the 600-word
  limit, no banned phrases, no payout address).
- `maxy-finding-1-form-siap-tempel.md`,
  `maxy-finding-3-form-siap-tempel.md` — ready-to-paste
  `{ summary, details, replyTo }` JSON bodies for
  `POST /security-reports` (field shape from
  `https://maxy.co/docs/system-routes`, read 14 Dec 2026), with
  the reply address and API base left for the user to fill.

## Not checked

Candidates 2 (cross-chain proof replay) and 4 (free `filler`)
from round 219 were not PoC'd this round. Solana program, HTTP
API, SDK; OpenZeppelin internals; full live allowlist beyond the
round-219 Base/Arbitrum reads. No live state was read this round
beyond the program docs pages; no on-chain call was made.
