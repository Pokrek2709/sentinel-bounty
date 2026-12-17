# Actor trust map — round 285 (17 Dec 2026)

Peta kepercayaan aktor: who can do what, and if they turn malicious
or careless, who pays? Round 4 of the r282–r290 experienced-hunter
adaptation sequence approved 17 Dec 2026 (r282 target-smell, r283
chain-dig, r284 diff-priority). Local lab only, no target
contacted, no login/submit/scanner/X.

## What was built

- `src/analysis/actor-trust-map.js` — pure functions, zero I/O,
  zero network. `buildActorTrustMap({actors, expectedKinds?,
  source?})` builds the matrix actor × capability ×
  impact-if-malicious / impact-if-careless, with a verdict and
  reasons per cell. `enumerateActorsFromSource(source)` scans
  Solidity-ish source for actor shapes; `renderTrustMapMarkdown`
  renders the matrix for a round doc.
- `scripts/actor-trust-map.cjs` — offline CLI over files already on
  disk: `--input <actors.json> [--source <file.sol>] [--format
  json|markdown]`. Exit 0 complete map with only clean/by-design
  cells, 1 flagged or unknown/needs-evidence present, 2 usage/IO.
- `tests/actor-trust-map.test.js` (14 tests) +
  `tests/fixtures/actor-trust-maxy-r285.json` — retrospective Maxy
  fixture from round docs only, plus synthetic discrimination
  cases. Explicitly not a new audit of Maxy.

## Actors and verdicts

Actor kinds: `owner`, `keeper`, `relayer`, `oracle`, `solver`,
`user` (anyone), plus `admin`, `guardian`, `pauser`, `operator`,
`treasury`, `governance`, and `role` (named roles such as
`KEEPER_ROLE` carried in `roles[]`). The default expected set is
owner/keeper/relayer/oracle/solver/user; the operator can narrow
it explicitly, never implicitly.

Per-cell verdicts:

| Verdict | Rule |
| --- | --- |
| `flagged` | Harmful effect over someone else with no consent binding held by an unprivileged actor, or the victim named through a free parameter; or governance-grade power under a 1-of-1 key, a live threshold below the documented one, or timelock 0 against a documented delay; or a privileged actor moving funds unbounded to an arbitrary destination |
| `by-design` | Harmful power that is documented, bounded, and evidenced — a stated trust assumption (multisig + timelock pause, capped keeper harvest, oracle with deviation bound + staleness). Trusted is not the same as flagged |
| `needs-evidence` | Harmful capability whose consent binding, documentation, bounds, or evidence pin was not checked (`null`/absent), or an enumerated actor with no capability recorded |
| `clean` | Own assets only, consent-bound (`self`/`signature`), or read-only |

The discriminator that keeps this honest: a privileged actor with
`consent: none` (owner pause, oracle push) is the normal trust
shape and is judged by governance/bounds/documentation, while an
unprivileged actor — or anyone naming the victim through a free
parameter — exercising a harmful effect over a third party flags
immediately. Documentation does not rescue an unbounded drain.

## Fail-closed enumeration

An expected actor kind that was not enumerated is reported in
`unknownActors` with status `unknown` — never silently absent,
never clean. The same holds for an actor found by the source scan
(`onlyOwner`, `onlyRole(X_ROLE)`, `hasRole(X_ROLE, …)`, `address`
state vars/params named owner/keeper/relayer/oracle/solver/…,
`address filler` as the solver-alias shape, public/external
functions as the plain-user surface) but not enumerated with
capabilities. Overall status is `flagged` if any cell flags, else
`unknown` while any actor is unknown or any cell needs evidence,
else `by-design` / `clean`. An incomplete map can therefore never
read clean.

## Retrospective validation: Maxy

From the r219/r222/r223 round records only:

- **Candidate 4 flags.** Anyone calling `commitBuyEscrow` with a
  free `filler` parameter freezes a 10,000 USDC escrow in a
  solver's name for a net 50 USDC (PoC-confirmed r223, Low claim):
  `user × freeze-escrow × actsFor=solver × consent=free-parameter`
  → `flagged`, with malicious and careless (mistyped filler)
  impacts stated.
- **Governance flags.** Safe threshold 1 with a single owner on
  every chain and timelock `getMinDelay()` = 0 on BNB/Avalanche,
  against documented multisig + 48h timelock (r223 read-only
  reads; "multisig" encoded as documented threshold ≥ 2): the
  upgrade/rule-change cell flags on all three reasons — 1-of-1,
  threshold below documented, timelock 0.
- **The rest discriminates.** Solver filling its own escrow is
  `clean`; owner allowlist management with unchecked
  documentation/bounds is `needs-evidence`, not cleared; keeper,
  relayer, and oracle were not enumerated in the fixture and read
  `unknown`, so the map is honestly incomplete (`complete:
  false`) even though it already flags.

## Discrimination cases (synthetic)

- A by-design system (owner multisig 3-of-5 + 48h timelock pause,
  capped keeper harvest to the vault only, signature-bound
  relayer, bounded oracle, self-bound solver/user) yields 3
  `by-design` + 3 `clean`, zero flagged, status `by-design`.
- Mutating only the governance record to 1-of-1 / timelock 0
  flips the same pause cell to `flagged`.
- The same `commit(filler)` capability flips `flagged` →
  `by-design` when consent changes from `free-parameter` to
  `signature` (documented + bounded held constant).
- Dropping the oracle from the by-design system makes the whole
  map `unknown`, not clean.
- Source scan of a synthetic settler finds owner, `KEEPER_ROLE`,
  oracle, solver (via `address filler`), and user.

## Honest limits

- The helper judges the shape of the trust assumptions handed to
  it, never their truth: a capability described wrongly (bounds
  claimed but absent in code) gets a wrong verdict. Evidence pins
  are required precisely so a human can re-check each cell.
- Source enumeration is pattern-based (Solidity shapes above); an
  actor hidden behind a proxy, a generic `address account`, or
  off-chain infrastructure will not be found by the scan — which
  is why absence reads `unknown`, and why the structured input,
  filled from docs + live reads, is the primary source.
- `by-design` means "documented, bounded, evidenced", not "safe":
  a documented 3-of-5 pause is still a trust assumption a report
  should state, and programs differ on whether privileged-actor
  impact is in scope at all.
- A flagged cell is a candidate or a docs-vs-live discrepancy,
  not a finding: it still needs the reachable-sequence,
  duplicate-audit, and pre-draft gates (r237) before any claim.
