# Track C submission-report standard v1 (round 126, 2026-11-29)

Binding standard for every Track C submission report — the email
sent to a bounty program — and for the Track C portion of the
round's capability report. Set by the user 29 Nov ~19:05 WIB:
reports must read as if written by a professional security
researcher, not as generic AI output.

## Language

English. The report goes to the program's security team.

## Structure

Every submitted finding follows this structure, in this order:

1. **Title** — one line, the vulnerability class and the affected
   function or component. No marketing language.
2. **Severity** — the program's own severity scale, with the
   one-sentence reason it fits that level.
3. **Summary** — two to four sentences: what is wrong, where,
   and what an attacker gains. Nothing else.
4. **Impact** — measured and concrete: who loses what, under
   what conditions, with numbers where they exist (amounts,
   addresses affected, preconditions). No bombast, no
   worst-case speculation presented as fact.
5. **Affected code** — file, line numbers, and commit or version
   (repository, branch or tag, commit hash). The reader must be
   able to open the exact code without asking.
6. **Root cause** — the mechanism, in code terms: which check
   is missing, which ordering is wrong, which assumption fails.
   Cite the lines.
7. **Proof of concept** — reproduction steps the team can run,
   plus the observed output (transaction hash, test output, or
   trace). A finding without a reproducible PoC is not submitted.
8. **Remediation** — the concrete fix, stated as a code change,
   not as advice ("add a check" is not a fix; "require X before
   Y at line N" is).
9. **References** — audit reports, prior issues, or
   documentation that bear on the finding, including anything
   that shows it is NOT a known/duplicate issue.
10. **Payout address** — the operator-supplied address, only in
    the submitted email, never in the repo or the round report.

## Evidence rule

Every claim carries its evidence: a code line, a PoC output, or
a number. A claim with no evidence does not go in the report.
Severity follows from the demonstrated impact, not from the
vulnerability's name.

## Anti-slop rules

- No filler and no generic introduction. Never open with a
  scene-setter ("In today's digital landscape...").
- No emoji. No hype. No empty adjectives ("critical",
  "devastating", "severe" — unless that is the program's
  severity label, justified in the severity section).
- No padding, no repetition, no restating the same point in
  three sentences.
- No self-praise ("thorough audit", "comprehensive review").
- No excessive hedging. State what was proven, what was
  checked and found clean, and what was not checked — each
  plainly, once.
- Dense and precise: shorter and sharper beats longer and
  watery. Cut any sentence the finding does not need.

## When there is no confirmed finding

The same standard applies to a negative result. The round
report states, without inflation: what was audited (targets,
files, commits), what was checked (detectors run, manual checks
performed), and the result (no confirmed finding). An empty
result is reported as an empty result — never dressed up as a
finding, and never padded to look like one.

## Scope of this standard

This standard governs the submission email and the Track C
audit section of the capability report. It does not change the
round's other artifacts (CHANGELOG, detector docs, CI records),
which keep their own formats. A submission that cannot meet
this standard — no PoC, no affected lines, no measured impact —
is not submitted.
