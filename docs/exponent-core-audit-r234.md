# Exponent Core source audit r234 (2026-12-15)

Local source audit of `exponent_core` on the user word 15 Dec 2026
10:30 WIB ("Jalankan r234 audit source exponent_core lokal").
Source read as text only: no install/build script run, no
transactions, no request to any Exponent API/backend, no live
probing, no email sent. Kill switch `active: false` at round start.
Evidence in `r234-work/` (workspace sentinel-bounty): sweep script
and output, pure-logic PoC and output, draft finding.

## Target

Repo `https://github.com/exponent-finance/exponent-core`
(BUSL-1.1), cloned 2026-12-15, single published commit
`8a429680adfae32d74b4e4a3757730d0727b3a1a` (2026-10-13, "publish
exponent core"). Program `ExponentnaRg3CQbW6dqQNZKXp7gtZ9DGMp1cwC4HAS7`
(`programs/exponent_core/src/lib.rs:18`), Anchor 0.31.1, 42
instructions (discriminators 0-41). README names deployed commit
`f78b6818e8445b47b113abdf435f018ef1e4a8d6` and on-chain program hash
`a76706a183793c7f95f4e9fa98fcfeff829f16acab994eaa82f3b157732b8899`;
the deployed commit is not in the published repo, so published
source vs deployed bytecode relation is unverified this round.
Bounty (r233): Critical $300,000 / High $100,000 / Medium $10,000 /
Low $2,500 USDC, submit `security@exponentlabs.xyz`, PoC required,
no severity definitions published, no explicit safe harbor.

Audited: 76 Rust files, 12,966 lines — `exponent_core` 67 files,
libraries 8 files (`precise_number`, `time_curve`, `dec_num`,
`sy_common`, `amount_value`, `token_util`), `exponent_admin` 1 file
(336 lines, read as the trust boundary; it is a separate program
`3D6ojc8vBfDteLBDTTRznZbZRh7bkEGQaYqNkudoTCBQ`). No test files exist
in the repo (no `#[test]`, no test directories outside `target/`).

## Detector sweep

5 Rust detectors (`rust-unwrap-expect`, `rust-unsafe-block`,
`rust-transmute`, `rust-static-mut`, `rust-unchecked-arithmetic`)
over 76 files: 380 invocations, 0 errored, 142 findings.

- `rust-unwrap-expect` 135 — false positives as vulnerability
  findings. The sites are checked-arithmetic `expect`/`unwrap`
  (state accounting, e.g. `state/vault.rs` inc/dec helpers),
  return-data `unwrap` after SY CPI (`utils/sy_cpi.rs`), ALT
  deserialize `unwrap` (`instructions/util.rs:5-8`), and index
  accesses. A panic aborts the transaction atomically; no site
  writes state before a panic that survives it. Residual risk is
  denial of service on paths whose inputs an attacker controls,
  recorded under observations, not as findings.
- `rust-unsafe-block` 3 — false positives. All three are the bump
  allocator (`allocator.rs:105,107,127`), the standard Solana
  custom-heap pattern with alignment and top-of-heap checks
  (`allocator.rs:107-126`); dealloc is a no-op by design.
- `rust-unchecked-arithmetic` 4 — false positives. Regex hits on
  `#[cfg(...)]`/`#[global_allocator]` attribute brackets
  (`lib.rs:11,15,20`, `allocator.rs:133`), not arithmetic.
  Workspace release profile sets `overflow-checks = true`
  (`Cargo.toml:12`), so plain arithmetic panics instead of wrapping.
- `rust-transmute`, `rust-static-mut`: 0 findings.

## Confirmed finding (pure-logic PoC): vault emission over-credit

Existing yield positions are credited a newly added vault emission
from index zero, ignoring the emission's `initial_index`. Medium
claim. Draft prepared outside the repo
(`r234-work/draft-vault-emission-overcredit.md`, 583 words of
prose, banned phrases 0 hits); not submitted, and not yet
submit-ready (gaps below).

Mechanism, pinned:

- `add_emission` (cold admin) reads SY state and calls
  `Vault::add_emission` (`instructions/vault/admin/add_emission.rs:73-89`),
  which stores `initial_index = last_seen_index = final_index =`
  current SY emission index (`state/vault.rs:436-450,583-585`). The
  field comment says the initial index tracks "the first claimable
  index for yield positions after an emission has been added"
  (`state/vault.rs:559`). No code reads `initial_index` anywhere
  in the published source (searched 2026-12-15).
- A position that already held YT has no tracker for the new
  emission. `ensure_trackers` pushes one with
  `last_seen_index = Number::ZERO`
  (`state/yield_token_position.rs:134-144`, pin :139).
- `earn_emissions` then credits
  `calc_share_value(0, final_index, sy_balance)` =
  `floor(final_index * sy_balance)`
  (`state/yield_token_position.rs:121-131`;
  `utils/math.rs:4-13`). The interest tracker has a zero guard
  (`yield_token_position.rs:213-217`); the emission path has none.
- `collect_emission` claims the staged amount from the SY program
  and transfers it, less fee, to the owner
  (`instructions/vault/collect_emission.rs:97-123`).

PoC: `r234-work/poc_emission_tracker.py`, a pure-logic simulation
of the three functions (no Anchor/Solana toolchain in the
environment; the cloned source was not built or executed).
Balance 1,000,000, `initial_index` 0.50, first earn at 0.60:
existing position staged 600,000 against 100,000 earned since the
emission was added — 500,000 excess. Control position created
after the emission stages exactly 100,000, because `deposit_yt`
stages earnings before increasing the YT balance
(`instructions/vault/deposit_yt.rs` `handle_deposit_yt`), seeding
its tracker at the current index with zero balance. Output in
`r234-work/poc-output.txt`, PASS.

Impact bound: excess per existing position =
`initial_index * sy_balance` at its first earnings update after
`add_emission`. Whether the excess is paid in full depends on the
SY program honouring the robot account's claim; where staged
totals exceed the claimable amount, early claimants are paid and
later claims fail. Live amounts unquantified — not measured (no
on-chain reads this round). Precondition is a routine admin action
(adding an emission mid-vault with a non-zero SY index), not an
attacker action; an attacker can pre-position YT before an
anticipated `add_emission` to capture the excess.

Fix: seed the missing tracker at
`vault.emissions[index].initial_index` instead of `Number::ZERO`
(`yield_token_position.rs:139`).

Submit-ready gaps (Track C checklist): duplicate check incomplete
(audit PDFs listed in README/docs — OtterSec, Offside Labs
Oct 2024, Certora Jun 2025, Sec3 Nov 2025 — not read; GitHub API
rate-limited the listing call); PoC is logic simulation, not
program execution; deployed-commit relation unverified. Checklist
items 4 and 5 therefore fail; no submit without closing them and
the user's word.

## Manual review — checked, no further confirmed finding

- Account validation: vault/market instructions bind escrows,
  mints, ALT, SY program, and yield position with `has_one`/
  `address` constraints against the stored vault/market state;
  user token accounts are mint-checked by the token program on
  transfer/burn/mint; PDA seeds/bumps for vault authority, PT/YT
  mints, YT escrow, yield/LP positions, market, LP mint and
  escrows are derived and asserted (`initialize_vault.rs`,
  `market_two_init.rs:174-237`, `seeds.rs`). Admin instructions
  check hot/cold/pause principles against the `Admin` account;
  that account is a singleton PDA (`["admin"]`) in
  `exponent_admin`, so a second Admin account cannot be created
  through its init instruction. Pause admin can only clear status
  flags (`modify_vault_setting.rs:57-68`,
  `modify_market_setting.rs:45-56`).
- CPI: SY CPI account metas come from admin-configured
  `cpi_accounts` plus the stored ALT, never from user input
  (`state/cpi_common.rs`, `utils/sy_cpi.rs`); the SY program id is
  bound by `has_one` to vault/market state. Self-CPI targets the
  program's own id only (`instructions/self_cpi.rs` `do_cpi`),
  signer flags propagate from the transaction, and inner
  instructions re-validate accounts. Wrappers slice
  `remaining_accounts` by a user-supplied index; a bad index
  panics or fails inner validation, and mint/redeem SY calls act
  on the caller's own accounts under the SY program's checks.
- PT/YT accounting: strip mints at the watermark `py_index`
  (all-time-high rate, `state/vault.rs:131-133`), merge redeems at
  `sy_for_pt / pt_supply` floored, YT interest accrues on index
  delta with the zero guard, post-expiry surplus is capped by
  baseline PT backing (`state/vault.rs` `realize_post_expiry_*`).
  Rounding floors favour the vault/market in strip, merge,
  collect, add/remove liquidity (`libraries/time_curve/src/math.rs`
  `add_liquidity`/`rm_liquidity`).
- Market: `trade_pt` enforces opposite-sign SY/PT deltas and the
  caller's SY constraint (`trade_pt.rs:192-210`); buy/sell YT
  flash flows assert repayment and set/reset
  `is_current_flash_swap` around the inner trade with reloads
  (`buy_yt.rs:259-288`, `sell_yt.rs:252-270`). LP emission/farm
  trackers start at a zero-start index created by the program
  itself (`add_market_emission.rs:64-68`, farm `index: ZERO` in
  `state/market_two.rs` `add_farm`), and new LP positions seed
  trackers at the current index (`state/lp_position.rs:40-68`), so
  the vault-emission defect does not repeat there. Farm funding is
  collected at `add_farm` for rate × duration.
- Init/reinit/close: vault and market are `init` PDAs (market
  seed includes `seed_id`, zero rejected in `MarketTwo::new`);
  no close instruction exists; position init is permissionless
  but PDA-bound to owner+vault/market and starts at zero balance.

## Observations (unconfirmed or admin-trust, no draft)

- `exponent_admin` boundary: `realloc_admin` is permissionless
  (any signer, unchecked account, no rent top-up;
  `exponent_admin/src/lib.rs` `realloc_admin`), and
  `initialize_admin` sets `uber_admin` to the program id itself,
  which cannot sign — as published, principle admins could never
  be added, so the deployed admin program or its account history
  must differ from this source. Separate program; not pursued.
- Cold-admin index shifts: `RemoveVaultEmission` /
  `RemoveMarketEmission` remove a tracker without touching user
  position trackers or `cpi_accounts.claim_emission`, misaligning
  staged balances by index. Admin action; recorded only.
- `modify_farm` surplus withdrawal compares the farm account
  balance against future need, which includes staged-but-unclaimed
  rewards; shortening a farm can pull those back. Cold admin.
- `initialize_vault` does not bound `interest_bps_fee` at 10,000
  (the modify path does); above that, `collect_interest` fee
  exceeds the amount and panics until fixed. Hot admin at init.
- `buy_yt` leftover SY is repaid to the market but not credited to
  `financials.sy_balance`, understating LP accounting by the dust
  amount (`buy_yt.rs:283-313`). Conservative direction.
- `update_from_sy_state` indexes `vault.emissions[index]` for
  every SY emission index (`state/vault.rs:423-431`); an SY state
  with more indexes than the vault has emissions panics every
  vault update. SY program and `cpi_accounts` are admin-configured
  trust.
- Market math is f64 (`time_curve`); balances above 2^53 base
  units lose integer precision. No exploitable rounding direction
  demonstrated.

## Not checked

Deployed bytecode vs published source; SY interface programs
(Generic/Kamino/marginfi/Jito/Perena) and their behaviour on
over-claim; CLMM/orderbook/vault/tranching programs (closed
source, r233); live vault/market state and amounts; audit report
PDFs; frontend/backend/API; `exponent_admin` deployed state.

Scope-completeness checklist:

- Deployed bytecode vs source: not compared — no verifiable build
  run (source not built this round) and the deployed commit named
  in the README is absent from the published repo.
- Test files swept: 0 — the repo contains no test files; the 76
  swept files are all production source, 380 invocations, 142
  findings, verdicts above.
- Read-only on-chain reads: none this round (r233 authority reads
  stand). Source and audit listing came from public GitHub; one
  GitHub API call was rate-limited, recorded above.
- Off-chain boundary: Exponent backend/API, frontend, SY interface
  programs, and admin key holders are outside this audit; the SY
  program is treated as admin-configured trust per vault/market.

## Metrics

Recall 40/40, FP 11 → 11, no detector change (audit round; the
142 sweep findings are target-code verdicts, not harness FP).
Suite unchanged (docs-only round, no code change in this repo).
Next candidates: close the draft's submit-ready gaps (read audit
PDFs, verify deployed source relation, Anchor-level PoC if a
toolchain is approved); interface + `exponent_admin` authority
reads from r233; Hookdeck is a separate track.
