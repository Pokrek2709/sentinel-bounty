# Exponent interface + admin authorities r236 (2026-12-15, partial)

Read-only continuation of the r233 recon: upgrade authorities of
the five interface programs and the undocumented `exponent_admin`
program. `getAccountInfo` on public RPC only; no transactions, no
Exponent API/backend/frontend calls, no email. Kill switch
`active: false`. Evidence in `r236-work/` (workspace
sentinel-bounty): `evidence.json`, `summary.md`,
`read_interface_admin.py`.

## Docs claim and program ids

Security page (`https://docs.exponent.finance/user-documentation/security`,
updated 2026-11-24, re-read 2026-12-15 ~05:11 UTC) lists the five
interface programs — Generic
`XP1BRLn8eCYSygrd8er5P4GKdzqKbC3DLoSsS5UYVZy`, Kamino
`XPK1ndTK1xrgRg99ifvdPP1exrx8D1mRXTuxBkkroCx`, marginfi
`XPMfipyhcbq3DBvgvxkbZY7GekwmGNJLMD3wdiCkBc7`, Jito Restaking
`XPJitopeUEhMZVF72CvswnwrS2U2akQvk5s26aEfWv2`, Perena
(deprecated) `XPerenaJPyvnjseLCn7rgzxFEum6zX1k89C13SPTyGZ` — and
states, under "Multisig Controls": "Sensitive admin actions are
governed through a multisig rather than a single key." Under
"Admin control under multisig": mutable code and adjustable
parameters, "Exponent's admin parameters are governed by a
multisig of multiple core contributors", "For its multisig
setup, Exponent uses Squads". The claim is protocol-level: no
per-program authority, threshold, or timelock is published, and
the interface programs are not named in the multisig text itself,
though they are listed on the same page. `exponent_admin`
(`3D6ojc8vBfDteLBDTTRznZbZRh7bkEGQaYqNkudoTCBQ`, `declare_id!` in
the exponent-core repo, r234 local copy) appears in no docs
program table; the repo Anchor.toml lists it under localnet, so
whether it is deployed on mainnet at that id is itself a read
this round still owes.

## Reads before the rate-limit stop (2026-12-15T05:11:53–05:12:44 UTC)

Endpoint api.mainnet-beta.solana.com. The Kamino IDL read
returned HTTP 429 at 05:12:44 UTC; following the r233 pattern
(fallback endpoints only on timeout/error, never after 429) all
further RPC stopped for the round. No endpoint switch was made
to evade the limit.

| Program | Programdata | Deploy slot | Upgrade authority | IDL |
|---|---|---|---|---|
| Generic `XP1BRLn8eCYSygrd8er5P4GKdzqKbC3DLoSsS5UYVZy` | `54htmoqBdDQ3Bb3sc3Tbfuys2NLwBxsBXhLf154NGJHV` | 456137922 | `2tX7aHkV1r7am6bnTPqQJNBbEkbqDpNWHBYPahSQb9TP` | `Fm7KGmf5gvViSogjce7t5docozYDMxY8k8NfWMyFweu1`, does not exist |
| Kamino `XPK1ndTK1xrgRg99ifvdPP1exrx8D1mRXTuxBkkroCx` | `BAnmx2GbziQj5ETq58PwQyEr3xTsunCs5vqa116Us1XU` | 419911300 | `2tX7aHkV1r7am6bnTPqQJNBbEkbqDpNWHBYPahSQb9TP` | `DwuYXaf1zyPM5M9vjtGAYi7bUxeXqKx8rHJ6ErGDt9E7`, read failed (429) |

Both programs: owner upgradeable loader, executable, 1,141,440
lamports, program variant 2, programdata variant 3, authority
option 1 (set, not revoked). Context slots 481686814–481686967.

Authority identification by local derivation (no RPC):
`2tX7aHkV1r7am6bnTPqQJNBbEkbqDpNWHBYPahSQb9TP` is off-curve and
equals the Squads v4 vault PDA (seeds
`["multisig", multisig, "vault", 0]`, bump 255) of the r233 Core
multisig A `51smH7pBDKJDgmVnVks3gMWaPQFfmQ5s4Fc223yHcjuH` — the
same upgrade authority as Exponent Core itself. r233 values for
that multisig, not re-read this round: threshold 3, time_lock
36000 s (10 h), 5 members, config authority unset. Generic and
Kamino therefore match the docs multisig claim as far as read;
no single key, no threshold-1 or zero-timelock configuration.

## Verdict so far

No discrepancy in the part read, and no round verdict yet: four
of six programs are unread. No draft, nothing sent. This is a
rate-limit stop, recorded as such, not a clean result.

## Not checked

marginfi, Jito Restaking, Perena (deprecated), exponent_admin:
program account, programdata, deploy slot, authority, IDL all
unread. Kamino IDL account unread. Authority account and fresh
re-reads of multisigs A/B unread (threshold/time_lock/members
above are r233 values). Member-key holders, instruction logic,
balances/TVL, bytecode vs source, backend/API and frontend scope
not checked. Scope-completeness: deployed bytecode vs source not
compared (recon round); no test files swept, no detector
invocations, zero errored; read-only on-chain reads as listed
above, one HTTP 429 failure recorded; off-chain boundary is the
docs page plus the local repo copy only.

Continuation: rerun `r236-work/read_interface_admin.py` in a
later attempt after the public-RPC rate limit clears; the script
covers all six programs, known-multisig vault derivation first,
bounded tx-history identification only for an unknown off-curve
authority, fresh multisig parses, and stops again on any 429.

## Continuation attempt (2026-12-15T05:14:25–05:17:21 UTC)

On the user word "Lanjutkan r236 setelah rate limit reda"
(15 Dec 2026 12:13 WIB). Single endpoint
api.mainnet-beta.solana.com, 2.5 s spacing, `getAccountInfo`
only, zero failures, no 429, no endpoint switch. Evidence:
`evidence-continuation.json`, `read_interface_admin_cont.py`.

| Program | Programdata | Deploy slot | Upgrade authority | IDL |
|---|---|---|---|---|
| marginfi `XPMfipyhcbq3DBvgvxkbZY7GekwmGNJLMD3wdiCkBc7` | `7JvyEcy6T9Yfn6atLQCcnQs3ZQ977Ju4VK7RuZE7fk1G` | 419314332 | `2tX7aHkV1r7am6bnTPqQJNBbEkbqDpNWHBYPahSQb9TP` | does not exist |
| Jito Restaking `XPJitopeUEhMZVF72CvswnwrS2U2akQvk5s26aEfWv2` | `HvuAYUJjLMDimJ6cwhbJcUh9PQ5xegsN7hTrbCi2LrpQ` | 419314377 | same | does not exist |
| Perena (deprecated) `XPerenaJPyvnjseLCn7rgzxFEum6zX1k89C13SPTyGZ` | `6seBDdnFvFMUMnPLnvbySr99eBn7rY3bkBGJv3JQfwwK` | 419315494 | same | does not exist |
| exponent_admin `3D6ojc8vBfDteLBDTTRznZbZRh7bkEGQaYqNkudoTCBQ` | `Cs1uJ82iR5UsQ5H3JYcve13szjjDz3K7rK5HRaZ839An` | 419306984 | same | does not exist |

All four exist on mainnet — exponent_admin included, despite
the localnet Anchor.toml listing — upgradeable-loader owned,
executable, authority option 1. Kamino IDL re-read at slot
481688290: does not exist, so no interface program publishes
an on-chain IDL. Context slots 481687521–481688290.

Fresh multisig re-reads this attempt: A
`51smH7pBDKJDgmVnVks3gMWaPQFfmQ5s4Fc223yHcjuH` threshold 3,
time_lock 36000 s (10 h), 5 members, transaction_index 211;
B `HcidMCHfg7M8XQv2YGVQB2XUtXjor65DnK5gMg3eZDa1` threshold 3,
time_lock 14400 s (4 h), 6 members, transaction_index 67 —
both unchanged from r233. The authority account itself:
system-owned, off-curve, 30,669,649 lamports, Squads v4 vault
PDA index 0 of multisig A.

## Final verdict

All six programs — five interface plus exponent_admin — are
upgradeable under the same Core multisig A vault
(`2tX7aHkV...`, threshold 3, 10 h time_lock, 5 members) as
Exponent Core itself. That matches the docs claim
("Sensitive admin actions are governed through a multisig
rather than a single key"; Squads named as the setup). No
single key, no threshold-1, no zero timelock anywhere in the
interface/admin set. No discrepancy, no draft, nothing sent.
The r233 recon remainder is now closed.

## Not checked (final)

Member-key holders and whether the 5 keys are distinct people;
instruction logic of the interface/admin programs; deployed
bytecode vs source; balances/TVL; backend/API/frontend scope.
Recon round: no detector invocations, zero errored; read-only
on-chain reads as listed, one HTTP 429 in the first attempt
recorded above.
