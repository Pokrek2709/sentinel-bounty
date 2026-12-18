# Unreachable-denominator mitigation + reporting rules (round 326, 18 Dec 2026)

Last round of the r320–r326 gap-closing sequence ordered by the
user ("Tutup semua celah dalam beberapa ronde ke depan",
18 Dec 2026 10:22 WIB; "Tetap lanjut" 11:01 WIB). Local lab
only: no live hunting, submit, email, X post, or transaction.

## Why

The r308 coverage denominator made unreachable cells visible,
but a cell only needed a free-text reason. Field rounds then
landed large unreachable remainders recorded as prose:
Intmax r314 10/56 unreachable, Intmax core-ZK r317 12/56,
Keeper r318 15/56, Maxy Anchor r315 16/32, Superstate r316
23/56. Nothing forced the public alternative sources to be
tried first, nothing classified *why* a cell was unreachable,
and nothing stopped a later summary from flattening
"honestly empty over an accounted denominator with a large
unexamined remainder" into "clean". This round closes that
gap in `src/analysis/coverage-matrix.js` (the r308 module),
wired through `scripts/coverage-matrix.cjs` and the r321
text-sweep cell derivation.

## 1. Alternative sources that must be accounted for first

Before a cell may be declared `unreachable`, every public
alternative source below must be accounted for **in this
order** (strongest evidence first), each with an outcome, an
evidence pin (what was checked, where, what came back), and
the date attempted:

| # | source | what counts as the attempt |
|---|---|---|
| 1 | `explorer-verified-source` | block-explorer / Sourcify verified source for the deployed address (or the chain equivalent); pin the address + explorer result |
| 2 | `official-docs` | program/project official docs, scope and resources pages; pin the page and what it does/does not publish |
| 3 | `public-idl-abi` | public IDL/ABI/interface artifact (Anchor IDL, ABI JSON, interface repo); pin where it was looked for |
| 4 | `release-artifact` | release builds/binaries/source archives (GitHub releases, store builds); pin tag/version checked |
| 5 | `package-registry` | package registry source (npm, crates.io, PyPI, Maven); pin package name/version checked |
| 6 | `audit-archive` | published audit reports/archives covering the cell; pin report + date + scope line |

Outcomes per source: `not-found`, `found-insufficient`
(found, but does not cover this cell — say why in the pin),
`blocked` (exists but not obtainable under the round rules),
`not-applicable` (cannot apply to this cell — justification
in the pin, e.g. explorer source for a backend cell). A
source is never silently skipped: the record is exactly six
entries in the fixed order, validated fail-closed. Until the
record exists the cell is `pending` (mitigation not done),
not `unreachable` — the r321 `deriveSweepCoverageCells` now
derives exactly that, and only derives `unreachable` when the
file record carries the cause + attempt record.

If an attempt actually obtains covering material, the cell
stops being unreachable: it becomes tested (with its method
named honestly, e.g. text-sweep vs detector-sweep per r321)
or pending review. `found-insufficient` is for material that
exists but does not cover the cell's domain.

## 2. Unreachable cause classes

Every unreachable cell carries one `unreachableCause`; the
class decides the next mitigation step, so free text alone
is no longer accepted:

| cause | field example | next step (recorded in the work order) |
|---|---|---|
| `source-not-public` | Maxy r315 program cells, source/IDL unpublished | re-check publication/scope each round; request source/IDL via the program channel |
| `native-not-in-repo` | Keeper r318 mobile native Android plugin absent | obtain native artifact/store build or a device with the module |
| `backend-service` | Keeper r318 multichain authorization backend | program rules + own account + explicit user risk decision before live API work |
| `runtime-device` | Keeper r318 Chrome iframe/`tabs.create` behavior | real device/browser runtime confirmation under the user word |
| `external-library` | Keeper r318 external crypto libraries; Intmax r317 vendored framework transcript | pin + review exact version, or record the trust assumption |
| `execution-risk-blocked` | Intmax r314 verifier submodule empty + execution-risk | obtain bytes via a public alternative source, or explicit user word |

The matrix reports `unreachableByCause` counts so a remainder
reads as a classified list, not one lump.

## 3. Reporting rules (mechanical, `validateCoverageClaim`)

- **Same sentence.** An honestly-empty claim must name the
  denominator and the unreachable count in the same sentence
  as the claim ("Honestly empty over denominator 56 cells
  (44 tested-negative, 12 unreachable, 0 positive)"). Numbers
  in another sentence do not count; wrong numbers are
  rejected; a claim with no built matrix (no anchored
  denominator) is rejected outright.
- **No clean language with unreachable > 0.** `clean`,
  `bersih`, `no findings`, `tidak ada temuan`, etc. are
  rejected while any cell is unreachable (and while
  incomplete or positive). `canClaimClean` requires complete
  + 0 positive + 0 unreachable. Negated forms — "not proof
  the wallet is clean", "bukan bukti bersih" — are the
  required honesty and pass.
- **Thresholds / escalation** over unreachable ÷ denominator:
  - `noted` (>0, ≤25%): honestly-empty allowed with the
    same-sentence rule; mitigation work orders parked.
  - `elevated` (>25%, <50%): escalation mandatory —
    coverage-limited label plus a remainder note naming what
    stays unexamined; mitigation work orders open. Keeper
    r318 (15/56 = 26.8%) and Superstate r316 (23/56 = 41%)
    sit here.
  - `dominant` (≥50%): honestly-empty is **not** an allowed
    headline however well accounted; the verdict is partial.
    Maxy r315 (16/32) sits exactly on this line.
- **Mitigation work orders.** `deriveUnreachableMitigation-
  WorkOrders` emits one r301-shaped work order per
  unreachable cell (cause, reason, all six attempt outcomes,
  next step per cause), parked while noted, open once
  escalation is required. The CLI prints them as
  `mitigationWorkOrders` and `--claim "<text>"` runs the
  reporting validator (exit 1 on a rejected claim).
- The rendered markdown verdict obeys its own validator
  (pinned by test for 0/1/2/3 unreachable of 6).

## Validation and limits

6 new tests in `tests/coverage-matrix.test.js` (+1 updated
r321 derivation test): unreachable without cause/attempts,
short record, wrong order, missing evidence pin, and stray
cause on a tested cell all throw; honestly-empty without
denominator+unreachable in the same sentence (including
numbers in a different sentence, wrong numbers, and no
matrix) is rejected; clean/bersih/no-findings/tidak-ada-
temuan with unreachable > 0 is rejected while negated clean
passes and clean passes at 0 unreachable; elevated requires
the remainder note; dominant blocks honestly-empty;
mitigation work orders parked vs open; rendered verdict
passes the validator.

Honest limits: attempt records are operator-reported — the
validator proves the record is complete, ordered, and
pinned, not that each attempt really happened (same trust
shape as tested-cell evidence pins). The claim validator is
lexical (EN/ID terms listed above); a paraphrase outside the
list can still overclaim in prose, which is why the matrix
fields (`canClaimClean`, `canClaimHonestlyEmpty`,
`unreachableLevel`) travel with the verdict. Historical
pre-r326 coverage records (r314–r318 JSON) lack cause/attempt
fields and are rejected if rebuilt as-is — they must be
backfilled with the attempts actually made, never
grandfathered silently. Thresholds 25%/50% are stated rules,
not measured optima; they are constants
(`UNREACHABLE_ELEVATED_RATIO`, `UNREACHABLE_DOMINANT_RATIO`)
so a future round can recalibrate against field outcomes.
