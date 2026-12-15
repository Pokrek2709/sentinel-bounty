# Exponent draft gap closure r235 (2026-12-15)

Round on the user word 15 Dec 2026 12:05 WIB: close the three
gaps left by r234 — audit-PDF duplicate check, deployed-commit
relation, Anchor PoC — for the vault-emission over-credit draft.
No email sent, no transactions, no Exponent API/backend requests.
Read-only RPC and public documents only. Kill switch
`active: false`. Evidence in `r235-work/` (workspace
sentinel-bounty): `pdf/`, `deployed/`, `poc/`, `sy/`.

## Outcome first

The draft is **not submit-ready and should not be submitted**.
The arithmetic in r234 is correct, but the scenario it needs is
not reachable through the core instruction sequence, and the
zero seeding it flags is the fix an auditor recommended. Detail
below; the draft carries a status header recording this.

## Gap 1 — audit PDFs (duplicate check)

All four published `exponent_core` audit PDFs were downloaded
from `exponent-finance/exponent-audits` (sizes match the GitHub
API listing) and text-extracted; keyword search per page.

- Certora Jun 2025 (57 pp, commit `1153aae`), L-02 pp.20-21,
  Low, Fixed: "User loses emission rewards when new emissions
  are added to active vaults". `ensure_trackers` then seeded a
  missing tracker at `emission.initial_index`; Certora called
  that an under-credit ("incorrectly initializes user positions
  with the vault's initial_index instead of zero"), recommended
  zero ("for emissions added after vault creation, zero is
  correct"), status "Fixed in #2499 / Fix reviewed". The code
  r234 flagged is the result of that fix.
- Sec3 (20 pp, report 15 May 2026, `exponent_core_simple`
  commit `2d6bbaf`): no `initial_index`/`tracker`/
  `ensure_trackers` hit. Its emission findings are other
  mechanisms (emergency-mode balance, remove-emission shift,
  add-emission fee).
- OtterSec Oct 2024 (39 pp, commit `a9d3a6b`): no seeding hit;
  nearest is OS-EXF-SUG-05 (p.33) on `last_seen_index =
  final_index` in `earn_emissions`.
- Offside Labs Oct 2024 (15 pp, commit `78bb3be`): no seeding
  hit. `over-credit`/`overcredit`/`index zero`: zero hits in
  all four PDFs.

Not a literal duplicate, but the bounty excludes findings
already disclosed in audits, and triage would point at L-02.

## Decisive follow-up — SY-side semantics and reachability

Because L-02 and r234 rest on opposite assumptions, the SY
side was traced (`r235-work/sy/sy-semantics.md`):

- The r234 scenario cannot be reached. The robot account is
  created at `initialize_vault` (`initialize_vault.rs:302-303`);
  SY balance enters only through strip (`strip.rs:155-167`).
  `update_from_sy_state` indexes `self.emissions[index]` for
  every SY emission (`vault.rs:423-430`), so while the SY
  program has an emission not yet added to the vault,
  strip/deposit/withdraw/stage/merge panic-revert. An emission
  whose index is already 0.50 before the vault exists must be
  added to the vault before the first strip — no funded YT
  position exists when `initial_index = 0.50` is recorded —
  and later positions earn at zero balance before balance is
  added (`deposit_yt.rs:179-203`), effectively starting at
  0.50. No over-credit on this path.
- The Certora scenario is the only existing-position path.
  Vault `add_emission` harvests first (`do_deposit_sy(0)`),
  then records the index (`admin/add_emission.rs:73-88`,
  `vault.rs:436-450`). A new SY emission seeds at index zero
  (marginfi_standard, quoted in OtterSec OS-MGI-SUG-00); the
  index rises by `token_amount/sy_supply` on refresh; a
  position's claimable is `(share_index - last_seen) *
  sy_balance` (generic_standard `position.rs:73-87`). Vault
  operations are frozen between SY-add and vault-add (panic
  above), so YT holder composition cannot change in the gap;
  staged `initial_index * sy_balance` is backed by the robot's
  claimable in aggregate if the robot's SY tracker seeds at
  zero — Certora L-02's explicit premise ("vault's position
  earns", p.21), consistent with zero-seeding elsewhere in
  core (`personal_yield_tracker.rs:33-40`,
  `market_two.rs:811-818`).
- Not verifiable from public source: the SY tracker seeding
  line itself (SY source not public; Generic/marginfi programs
  not verified in the OtterSec registry; the audit quote of
  generic `Position::ensure_trackers` is cut at the
  missing-tracker branch). Over-credit would need SY seeding
  at the running index, contradicting L-02's premise, with no
  public evidence for it.
- `collect_emission` claims from the SY program before paying
  escrow (`collect_emission.rs:97-123`); excess staged cannot
  mint tokens, a full claim reverts.

## Gap 2 — deployed bytecode vs source

Read-only RPC (context slot 481,685,119): programdata
`BA7Hr379x6GD59VrFtW7zaYnuY64deZEkngHK93qrK7u`, deploy slot
456,483,984 (2026-10-13T15:01:25Z, no upgrade since), upgrade
authority `2tX7aHkV1r7am6bnTPqQJNBbEkbqDpNWHBYPahSQb9TP`.
Bytecode trimmed of zero padding: 1,480,137 bytes, sha256
`165608ddaf16ae20d69ec95e9ec386b37f2a30a4c6b01b1a2c037d2d5cac4d23`.

The README hash claim does not hold: `a76706a1...` is not the
deployed hash. The OtterSec verify registry agrees
(`on_chain_hash` = `165608dd...`, `is_verified: false`); a
build of the README's deployed commit `f78b6818...` does
produce `a76706a1...` but `matches_deployed: false`; no
verified build exists for the deployed hash. The registry PDA
points at commit `a5ffb39a...` with an empty executable hash —
the untested candidate. Both candidate commits are reachable
as raw GitHub objects and carry the same flagged lines
(zero seed, unread `initial_index`) as the published commit.
Bytecode strings: 52 source paths, all a subset of the
published source, no foreign paths; emission instruction
names and all 30 published error messages present. That is
structural consistency, not proof of logic. No rebuild was
run (no cargo/anchor/solana/docker; nothing installed).

## Gap 3 — Anchor PoC

Not feasible this round, measured: no docker/cargo/rustc/
anchor/solana; node v24.22.1 and python3 3.12.3 only; ~1.0 GiB
RAM available of 7.8 GiB. The repo pins anchor 0.31.1 +
solana 4.0.0, 454 Cargo.lock packages, fat LTO — a multi-GB
toolchain install plus a long build at OOM risk. The repo has
no `tests/` at all and the path CPIs into external SY programs
(`utils/sy_cpi.rs:99,160,346`), so an honest end-to-end PoC
needs a mock SY program and harness written from scratch.

Instead the logic PoC was strengthened
(`r235-work/poc/poc_emission_overcredit_v2.py`, rerun clean,
9/9 cases, deterministic): exact 1e12-scaled `Number`
arithmetic (`libraries/precise_number/src/lib.rs:37,42,45,47`),
real instruction order traced with file:line pins, controls
and edges (initial index zero, final below initial, second
earn, multiple emissions, expired vault, fee split). It proves
the staging arithmetic only; it does not execute the program,
and per the reachability analysis the staged excess it shows
is backed or unreachable in the sequences core allows.

## Checklist and verdict

Pre-submit checklist (Track C v2): items 4 (PoC rerun clean)
and 5 (duplicate check listed) now pass mechanically; item 3
(severity mapped to evidence) no longer holds, because the
impact evidence collapsed. 12/13 mechanical, and the finding
itself is not sustained: scenario unreachable, zero seeding
is an auditor-recommended fix, SY-side premise unverified
against L-02. Recommendation: do not submit. At most, a
clarification question about SY tracker seeding — not a
vulnerability report. Scope-completeness: deployed bytecode
compared by hash/registry/strings (above, mismatch with
README, no verified build); test files none exist; read-only
reads listed above; off-chain boundary unchanged (backend,
frontend, SY programs closed-source). Errored invocations: 0.
Metrics unchanged: recall 40/40, FP 11.
