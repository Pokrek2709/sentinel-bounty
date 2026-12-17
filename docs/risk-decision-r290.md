# Risk-decision document generator (round 290, 2026-12-17)

Round 9 and last of the r282–r290 experienced-hunter adaptation
sequence. Local lab only: no watchlist target was fetched, logged
into, hunted, or submitted to; the retrospective documents below
are built only from data already recorded in repo/docs/memory,
with its dates stated. This round builds the document a user
risk decision is made from; it makes no decision.

## The gap

Round 288's pre-flight gate ends grey programs at no-go and says
they become huntable only when the program states the rule or the
user records an explicit risk decision against the no-go. That
decision had no shape: the Bullpen/WhiteBIT/Flexa watchlist
reasoning lived in prose notes of different ages (14/15/16 Dec
2026), and a user asked to decide could not see on one page what
the written rules actually permit, what is grey, what the
consequences are, and what each choice commits to. A risk
decision taken from scattered notes is a decision taken blind.

## The generator

`src/analysis/risk-decision.js` (`generateRiskDecision(record,
nowIso)`) + CLI `scripts/risk-decision.cjs --input <record.json>
[--case <name>] [--now <iso>] [--json] [--out <doc.md>]` (exit 0
on a decisive recommendation, 1 on unknown, 2 usage/IO). Pure,
zero network. The rendered document (Indonesian, ready for the
user's word) contains:

- **Provenance first** — target class, recorded reward, the date
  the data was recorded and its age, every source with pin +
  date, and the standing warning: this is recorded data, not a
  live read of the program page today; verbatim quotes + a fresh
  (≤24h) read are mandatory before a "buka" is executed.
- **What the written rules permit, verbatim** — quote + source
  pin per dimension (the six r288 dimensions). A recorded
  summary of an explicit rule is a separate, weaker class
  (`explicit-recorded-*`), rendered under its own heading and
  never upgraded to a quote: a summary is not permission held.
- **What is grey / unwritten** — dimensions assessed unknown
  (checked on a stated date, not stated: `unknown-assessed`,
  distinct from missing data), recorded-but-not-verbatim rules,
  and consequences assessed unknown, each with its note.
- **Consequences** — account ban, reward forfeit, legal/safe
  harbor, KYC; each `stated` / `possible` / `unknown` with
  detail + pin. A missing consequence reads unknown fail-closed.
- **Recorded opening conditions** with met/unmet/unknown status.
- **Current r288 pre-flight verdict, embedded** — the generator
  runs `evaluateLiveHuntingPreflight` on the record's
  `preflightRecord` and prints the decision plus every failing
  gate's reasons. No record = `not-run`, stated as such; a go is
  never assumed. Old recorded summaries read unknown/stale at
  the gate, and the document says that is deliberate.
- **Options + recommendation + exact user phrases** — buka /
  tetap-watchlist / skip, what each commits to, whether buka
  would run against the recommendation and the r288 no-go, the
  recommendation with its blockers named, and the three reply
  phrases verbatim (`"Buka X"`, `"Tetap watchlist X"`,
  `"Skip X"`). The document authorizes nothing: even buka still
  needs the user's explicit word, a fresh verbatim re-read, and
  a pre-flight go before the first live request.

## Recommendation discipline (fail-closed)

- **skip** — a written rule prohibits the planned method
  (verbatim or recorded). Hunting against a written prohibition
  is not a risk decision this document offers; only a re-read
  proving otherwise revisits it.
- **unknown** — data is missing (a dimension/consequence absent
  or unpinned, no provenance). No recommendation is manufactured
  from gaps; the default stays watchlist and every gap is named.
- **buka** — only when every dimension is explicit-verbatim
  compliant, the embedded r288 verdict is go, every recorded
  opening condition is met, and no consequence is unknown.
- **tetap-watchlist** — everything else fully assessed: grey
  dimensions, recorded-not-verbatim rules, pre-flight
  no-go/not-run, unmet conditions, unknown consequences. Opening
  from here is an explicit user risk decision recorded against
  the named blockers — never silence read as permission.

## Discriminative fixtures + retrospective documents

`tests/fixtures/risk-decision-cases-r290.json`: synthetic
explicit-complete (verbatim fixture wording, pre-flight go) →
**buka**; the same shape with automated-ai assessed unknown →
**tetap-watchlist** (the explicit-vs-grey discrimination);
written automated/AI prohibition → **skip**; missing dimensions/
consequences → **unknown**. Mutations prove recorded summaries
never count as verbatim, an unknown consequence or unmet opening
condition or absent pre-flight each block buka, and a missing
consequence is unknown rather than grey. 13 tests
(`tests/risk-decision.test.js`), including CLI exit codes and a
sync test pinning the checked-in examples to generator output.

Retrospective records from recorded data only (no fetch/login/
hunting; summaries are not verbatim quotes), rendered as
checked-in examples:

| Program | Data recorded | Grey core | Consequence profile | Recommendation |
|---|---|---|---|---|
| Bullpen (`docs/examples/risk-decision-bullpen-r290.md`) | 2026-12-14, `docs/web2-capability-v1.md` + memory | automated-ai, rate-limit, scanner-dos, own-accounts unstated; scope + safe harbor recorded-only | KYC possible at high tiers; reward-forfeit possible (submit channel inconsistent: Freshdesk / support@ / Discord) | tetap-watchlist, pre-flight no-go |
| WhiteBIT (`docs/examples/risk-decision-whitebit-r290.md`) | 2026-12-15, `bugbounty-defi/watchlist.md` | automated-ai, rate-limit, scanner-dos unstated; scope/own-accounts/safe-harbor recorded-only (safe harbor explicit but conditional) | reward-forfeit stated (disclosure before fix); KYC unknown | tetap-watchlist, pre-flight no-go |
| Flexa (`docs/examples/risk-decision-flexa-r290.md`) | 2026-12-16, memory verification note | automated-ai, rate-limit, scanner-dos, own-accounts unstated; scope + safe harbor recorded-only | reward-forfeit possible ($500–$150k, no severity table, full discretion); KYC unknown | tetap-watchlist, pre-flight no-go |

All three share the two unmet opening conditions (Web2 proven in
the field first; explicit user risk decision for a production
funds/payment/exchange class), so all three honestly recommend
tetap-watchlist today — with different blocker profiles, which is
the point of the document. WhiteBIT carries the strongest
recorded safe-harbor conditions and a mature program history;
Bullpen carries the channel inconsistency and possible high-tier
KYC; Flexa carries the widest discretionary reward range. None
holds a single verbatim quote, so none can pass r288 until the
rules are re-read live on the day — by design.

## Honest limits

- The generator judges the **record**, not the program: a wrong
  summary renders as confidently as a right one. Pins + dates +
  the verbatim/recorded split make every claim checkable; they
  do not verify it. The retrospective records inherit the
  accuracy of the 14–16 Dec notes and age from those dates.
- `buka` is a recommendation shape, not an authorization, and
  its bar (all-verbatim + pre-flight go + conditions met + no
  unknown consequence) is a stated policy choice: a program can
  be huntable in the real world and still read tetap-watchlist
  here until its rules are held verbatim and fresh.
- Consequences are assessed categories, not probabilities: the
  document names what can be lost and how firmly that is known,
  never a percentage. The user's risk decision remains a
  judgement the document prepares, not one it makes.
