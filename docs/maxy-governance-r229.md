# Maxy governance discrepancy r229 — reported, Medium claim

Round 229, 2026-12-14, on the user delegating the decision
("Kamu saja yang buat keputusan", 10:35 WIB) left open by r223.
Decision taken: report it, claimed Medium (up to $5,000). Not an
unprivileged exploit — the precondition is holding the sole
governance owner key — but the live configuration removes both
documented controls on the upgrade path for two chains at once,
which sits above Low and below High.

## Re-verification (read-only)

`eth_call` only, tag `latest`, 2026-12-14 03:39 UTC, all five
chains; addresses from `https://maxy.co/docs/upgrades-and-roles`
(read same day). Values identical to r223:

| Chain | Timelock `getMinDelay()` | Governance Safe threshold/owners | Sole owner |
| --- | --- | --- | --- |
| Base | 172800 | 1 / 1 | `0xd731812cbd52dd726a6f46a804642c84c7846663` |
| Arbitrum | 172800 | 1 / 1 | `0xd731812cbd52dd726a6f46a804642c84c7846663` |
| Robinhood Chain | 172800 | 1 / 1 | `0xd731812cbd52dd726a6f46a804642c84c7846663` |
| BNB Chain | 0 | 1 / 1 | `0x327c2972d53ee0347a8338061b1fcf889431afdc` |
| Avalanche | 0 | 1 / 1 | `0x327c2972d53ee0347a8338061b1fcf889431afdc` |

Every chain: governance Safe holds timelock PROPOSER+CANCELLER
(`hasRole` true), EXECUTOR open to `address(0)` (true),
`ProxyAdmin.owner()` = timelock, timelock holds
`DEFAULT_ADMIN_ROLE` on settler and verifier (true). Solver
Safe `0x36E6B9FC60c90700359c7d4A44eb3fafb0837dA7` reads 2-of-3
on all five chains, the documented multisig shape the
governance Safes do not have.

Docs claims quoted verbatim in the report (upgrades-and-roles,
read 2026-12-14): "Every upgrade passes through a 48-hour
timelock on all five chains" and "No single key can replace a
contract's code"; the same page's table prints 172800 for the
BNB Chain and Avalanche timelock
`0x402D5b4bEEA3Bb9e656C5E27D268d0B7C356Dcf8` and labels each
governance Safe "Safe multisig".

## Report and submit

Track C standard v2: prose 543 words outside the code block and
table, banned phrases 0 hits (searched mechanically), severity
quotes the program table verbatim with the key-compromise
precondition stated in Impact, duplicate check listed, Not
checked present, read-only `cast call` reproduction run verbatim
(outputs 0 / 1 / single owner / 0 / 172800 as printed in the
report). Checklist 13/13 (item 13 not applicable; item 9: no
payout address in the report).

Submitted 2026-12-14 10:40:30 WIB to
`POST https://openapi.maxy.co/v1/security-reports`: HTTP 201,
`received: true`, reference
`6f455f1c-44f8-4c22-aa52-8cb688c8d49b`. Draft, body, form,
evidence reads and receipt live outside the repo in
`~/workspace/sentinel-bounty/r229-work/`. Candidates 1–4 were
not resubmitted; no file was uploaded anywhere; no live
transaction was sent.

## Not checked

Who holds the sole owner keys; whether delay 0 and 1-of-1 are
intentional; pending timelock operations; role holders beyond
the probed accounts; escrow balances (funds at risk stated
unquantified in the report); Solana governance.
