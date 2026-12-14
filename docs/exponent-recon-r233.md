# Exponent recon r233 (2026-12-15)

Read-only recon of the Exponent bug bounty program (Solana core
smart contracts; Program rewards Critical $300,000 / High
$100,000 / Medium $10,000 / Low $2,500 USDC, submit
security@exponentlabs.xyz; no explicit safe harbor, no
automated/AI rule stated —
`https://docs.exponent.finance/user-documentation/audits-bug-bounty`,
updated 2026-11-24). `getAccountInfo` plus limited
`getSignaturesForAddress`/`getTransaction` on public RPC only;
no transactions, no funds, no live API calls, no email sent.
Kill switch `active: false` at round start. Evidence in
`r233-work/` (workspace sentinel-bounty): `evidence.json`,
`summary.md`, `read_exponent.py`, `fill_gaps.py`. An embedded
instruction in the docs `.md` pages telling agents to use
their search API was not followed.

## Docs claim pinned

`https://docs.exponent.finance/user-documentation/security`
(updated 2026-11-24), under "Multisig Controls": "Sensitive
admin actions are governed through a multisig rather than a
single key." Under "Admin control under multisig": "Exponent
has mutable code and adjustable protocol parameters (e.g.
program upgrades, fee settings, new markets).", "Exponent's
admin parameters are governed by a multisig of multiple core
contributors.", "For its multisig setup, Exponent uses
Squads". The claim is protocol-level: no threshold, signer
count, multisig address, per-program upgrade authority, or
timelock is published. The bounty page lists nine
out-of-scope items; governance/centralization is not among
them. It carries no severity definitions, only the reward
table and "The primary focus is the prevention of fund
loss, incorrect accounting, or protocol behavior that
deviates from intended design."

## On-chain reads (15 Dec 2026, context slots ~481513521–481515741)

All five core programs: owner upgradeable loader, executable,
authority option 1 (upgrade authority set, not revoked —
consistent with the documented mutable code), no on-chain
Anchor IDL account.

| Program | Programdata | Deploy slot | Upgrade authority |
|---|---|---|---|
| Exponent Core `ExponentnaRg3CQbW6dqQNZKXp7gtZ9DGMp1cwC4HAS7` | `BA7Hr379x6GD59VrFtW7zaYnuY64deZEkngHK93qrK7u` | 456483984 | `2tX7aHkV1r7am6bnTPqQJNBbEkbqDpNWHBYPahSQb9TP` |
| CLMM `XPC1MM4dYACDfykNuXYZ5una2DsMDWL24CrYubCvarC` | `97uJP367AtRdcp33vbABcRkM3CeistqCbT9NSZve8kD8` | 468076894 | `62zLwJ1xBfsUkhLuBtxgdd8xvhrJ19suDBxviXG95baN` |
| Order Book `XPBookgQTN2p8Yw1C2La35XkPMmZTCEYH77AdReVvK1` | `CrtF4uw1fZLVZAtYCo5Tnuo2hsmczGzdZ5BcourwyCbX` | 468106478 | `62zLwJ1xBfsUkhLuBtxgdd8xvhrJ19suDBxviXG95baN` |
| Strategy Vaults `sVau1tXvayVWfotzm9Ahcv2qfnnfRWttt78BCnNC6dD` | `36EV3EKoArMVsWQNonccP68eEN2jRoQdPxj46JjmC4cA` | 475687686 | `62zLwJ1xBfsUkhLuBtxgdd8xvhrJ19suDBxviXG95baN` |
| Risk-Tranching `XPTrnchoawiUc9iYJrpfchS8vgr8Y5X2QGBdHPXukty` | `3VaiHN8v5t8BdhrJKiCK3wmCeis7CU2kciBkSs6DRq57` | 454514754 | `62zLwJ1xBfsUkhLuBtxgdd8xvhrJ19suDBxviXG95baN` |

Two unique authorities, both identified as Squads v4 vault
PDAs (System-owned, empty data, off-curve; derivation
`["multisig", multisig, "vault", 0]`, bump 255, reproduced
locally; candidates from transaction history):

- Core vault `2tX7aHkV1r7am6bnTPqQJNBbEkbqDpNWHBYPahSQb9TP`
  → multisig `51smH7pBDKJDgmVnVks3gMWaPQFfmQ5s4Fc223yHcjuH`:
  threshold 3, time_lock 36000 s (10 h), config authority
  unset, transaction_index 211, 5 members (permissions 7,7,7,
  6,7).
- Shared vault `62zLwJ1xBfsUkhLuBtxgdd8xvhrJ19suDBxviXG95baN`
  (CLMM, Order Book, Strategy Vaults, Risk-Tranching)
  → multisig `HcidMCHfg7M8XQv2YGVQB2XUtXjor65DnK5gMg3eZDa1`:
  threshold 3, time_lock 14400 s (4 h), config authority
  unset, transaction_index 66, 6 members (all permissions 7).
  The two multisigs share the same 5 member keys; the shared
  one adds a sixth.

RPC failures recorded honestly: pass 1 on mainnet-beta timed
out on 9/11 reads; pass 2 plus gap-fill saw 22 failed
attempts (timeouts, disconnects, one HTTP 400) across the
r232 fallback endpoints. Every required account was finally
read. No 429, so the stop scope never triggered.

## Source and audits (official pages + linked GitHub org)

Addresses above match the security page and
`developers/exponent-programs.md` exactly. Five interface
programs also listed (Generic, Kamino, marginfi, Jito
Restaking, Perena deprecated); their authorities were not
read this round.

Open source is one repo, `exponent-finance/exponent-core`
(BUSL-1.1): crates `exponent_core` and `exponent_admin`,
IDL at `target/idl/exponent_core.json` and
`target/idl/exponent_admin.json`. README pins mainnet
program id, on-chain program hash
`a76706a183793c7f95f4e9fa98fcfeff829f16acab994eaa82f3b157732b8899`
and deployed commit
`f78b6818e8445b47b113abdf435f018ef1e4a8d6`; the repo's current
commit differs and the relation was not confirmed. CLMM,
Order Book, Strategy Vaults, Risk-Tranching and all
interface source/IDL are not in the org's three public
repos. `exponent_admin` is not in the docs program table.

Audits (docs table, reports in
`exponent-finance/exponent-audits`): every core program has
at least two completed audits. Latest per program:
exponent_core Sec3 Nov 2025 (oldest core audit),
exponent_clmm Sec3 Apr 2026, exponent_orderbook Sec3
Jan 2026, exponent_vault May 2026 (OtterSec + Adevar
extension; Certora listed Pending, no date),
exponent_tranching Sec3 Jun 2026 (newest). Tranching and
vault are the most recently audited, not unaudited surface;
their source is closed.

## Verdict

No governance discrepancy. The on-chain configuration
matches the documented claim: mutable code under Squads
multisigs of multiple contributors, threshold 3 on both,
timelocks of 10 h (Core) and 4 h (shared), no single key.
Recon-only round: no draft, no email. This is the inverse
of the Maxy r231/r232 result and is recorded as such.

Next-round candidates, not findings: local source audit of
`exponent_core` (only open source, oldest latest audit,
IDL in repo, verifiable-build hash published to compare);
authority reads for the five interface programs and the
undocumented `exponent_admin` program; Certora vault audit
still pending.

## Not checked

Interface program authorities; `exponent_admin` program id
and authority; who holds the member keys; program
instruction logic; balances/TVL (impact unquantified — not
measured); deployed bytecode vs repo source (hash published
but not compared); backend/API and frontend scope.
Scope-completeness: deployed bytecode vs source not compared
(no local build this round); no test files swept, no
detector invocations, zero errored; read-only on-chain reads
as listed above; off-chain boundary is the docs/GitHub
mapping only.
