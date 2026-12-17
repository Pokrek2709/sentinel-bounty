# Target-smell scoring — round 282 (17 Dec 2026)

Offline triage helper that scores a bug-bounty target from
structured signals before a round is spent on it: the signals an
experienced hunter reads first, made mechanical and fail-closed.
Local lab only — no target was contacted, no login, no submit.
This is round 1 of the r282–r287 experienced-hunter adaptation
sequence approved 17 Dec 2026.

## What was built

- `src/analysis/target-smell.js` — pure `scoreTarget(input)`,
  zero I/O, zero network. The operator supplies signals read from
  public program pages / prior round docs; the helper never
  fetches anything and a high score is a prioritization hint,
  never authorization to hunt.
- `scripts/target-smell.cjs` — offline CLI:
  `node scripts/target-smell.cjs --template`, or
  `--input target.json [--case <name>]`.
  Exit 0 prioritas/watchlist, 1 skip, 2 usage/IO error.
- `tests/target-smell.test.js` (11 tests) +
  `tests/fixtures/target-smell-cases-r282.json` (retrospective
  cases with per-case source notes).

## Signals and weights (100 points)

| Signal | Weight | Smell direction |
| --- | --- | --- |
| Audit depth + recency | 25 | none / in-progress ≫ light > none-published > standard > deep > multiple-deep; last audit >12mo +3, >24mo +6 |
| Recent source change | 15 | rewrite > major > minor > none, decayed after 180/365 days |
| Config hygiene | 15 | major docs-vs-live drift > minor drift > tidy |
| Reward vs crowding | 15 | high max reward + low crowd + many paid bands |
| Program age | 10 | young program = little picked over |
| TVL / trend (when given) | 10 | fast 90d growth smells; <$10k TVL and mature flat ≥$100M do not |
| Team size | 10 | small team = thin review capacity |

Verdicts: **prioritas** score ≥50 with confidence ≥0.60,
**watchlist** score 30–49 (or ≥50 capped by confidence),
**skip** below 30 or insufficient data. Every signal returns
points, weight, status, and a human-readable reason.

## Fail-closed data rule

An unknown signal is not zero smell and not clean. It earns 0
points, is reported `status: 'unknown'` with its weight, lowers
`confidence` (known weight / 100), and caps the verdict:
confidence <0.60 can never be prioritas, confidence <0.35 is
always skip however strong the known points are. `score` is
points earned on the full 0–100 scale and `scoreCeiling`
(score + unknown weight) shows how much of the scale is
unjudged — missing data widens uncertainty instead of silently
inflating a normalized score. Invalid input (negative numbers,
unknown enum/field, self-contradictory audit or config record)
throws; a typo fails loud instead of scoring as unknown.

One deliberate distinction: audit depth `none-published` means
the operator checked and found no published audit (moderate
smell, known signal); omitting `audit` means not checked
(unknown, fail-closed). `none` / `in-progress` mean the program
itself says no completed independent audit exists yet.

## Retrospective validation

Cases encoded only from facts in their round docs, as known
before/at the audit round; unknown signals omitted, never
guessed. Crowd rule applied consistently: Immunefi platform
listing = high, own program page/docs/email = low (operator
judgment, recorded in the fixture).

| Case | Score | Ceiling | Confidence | Verdict | Actual outcome |
| --- | --- | --- | --- | --- | --- |
| Maxy | 63 | 93 | 0.70 | prioritas | 12 reports submitted |
| Ticko | 42 | 87 | 0.55 | watchlist | testnet, low/info only, closed |
| Hookdeck | 36 | 71 | 0.65 | watchlist | 3 sessions, nothing confirmed |
| Aleo | 28 | 48 | 0.80 | skip | honestly empty |
| Rysk | 25 | 60 | 0.65 | skip | honestly empty |
| Zama | 22 | 57 | 0.65 | skip | honestly empty |

The helper discriminates as required: Maxy alone in prioritas,
Hookdeck/Ticko in watchlist, Rysk/Zama/Aleo in skip, with a
21-point gap between Maxy and the next case and an 8-point gap
between the watchlist floor (Hookdeck 36) and the skip ceiling
(Aleo 28).

Why Maxy scores high: audits stated as under way with none
completed (22/25), major config drift — timelock delay 0 vs
documented 48h and a 1-of-1 governance Safe vs documented
multisig (15/15), $100k max reward on its own docs page with
keyless submit (15/15), major deployment ~118 days before the
audit (11/15). Why the Immunefi three score low despite young
programs (age 9 points each): multiple deep audits (3/25),
tidy or near-tidy config, and high crowding eating the reward
signal.

## Honest limits

- n=6 retrospective cases, all from our own rounds; weights are
  hand-set from hunter heuristics, not fitted or validated on
  held-out targets. Aleo at 28 sits 2 points under the watchlist
  line — treat near-threshold verdicts as borderline, and read
  `scoreCeiling` before trusting any skip with low confidence.
- Program age rewards young Immunefi listings on old audited
  codebases (Rysk/Zama/Aleo all gained 9 age points); the audit
  signal had to outvote it. A young program on a young codebase
  is the intended smell; age alone proves nothing.
- Crowd is an operator judgment input, not measured. TVL and
  team size were unknown in all six cases, so those two signals
  are unit-tested but retrospectively unvalidated.
- The score estimates where findings are likelier, not whether
  hunting is authorized, in scope, or worth the fee/KYC/safe-
  harbor risk — those gates stay where they were.

## Metrics

Recall 43/43 (re-measured, measure-recall), FP 12 unchanged
(no detector touched, FP harness not re-run), crossref 8/8,
suite 3,654 tests (3,649 pass / 5 skipped / 0 fail, +11 new).
