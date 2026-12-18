# Track C submission-report standard v2 (2026-12-02)

Binding standard for every Track C submission report — the email
sent to a bounty program — and for the Track C portion of the
round's capability report. Set by the user 29 Nov ~19:05 WIB
(v1: reports must read as if written by a professional security
researcher, not as generic AI output) and **tightened by the user
2 Des 2026 (v2: every rule below is checkable — a report that
fails any check is not submitted, no exceptions)**.

## Language

English. The report goes to the program's security team.

## Structure

Every submitted finding follows this structure, in this order:

1. **Title** — one line naming the exact function AND the exact
   flaw ("Reentrancy in `withdraw()` lets a caller drain the
   same balance twice"). A class-only title ("Reentrancy in
   Pool") is not a title — rewrite it.
2. **Severity** — the program's own severity scale. Quote the
   program's severity definition verbatim, then map EACH of its
   elements to demonstrated evidence. If any element is
   unproven, the severity drops one level. No severity is
   argued from the vulnerability's name.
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
7. **Proof of concept** — reproduction steps the team can run
   VERBATIM (exact commands, exact inputs, exact environment:
   commit, toolchain version), plus the observed output
   (transaction hash, test output, or trace). A PoC that cannot
   be followed word-for-word is not a PoC. A finding without a
   reproducible PoC is not submitted.
8. **Remediation** — the concrete fix, stated as a code change,
   not as advice ("add a check" is not a fix; "require X before
   Y at line N" is).
9. **References** — audit reports, prior issues, or
   documentation that bear on the finding, including anything
   that shows it is NOT a known/duplicate issue. See the
   duplicate-check rule below.
10. **Payout address** — the operator-supplied address, only in
    the submitted email, never in the repo or the round report.

## Evidence rule (v2: pinned, not asserted)

Every factual sentence carries a pin: a `file:line`, a PoC
output (tx hash / test output), or a measured number. A claim
with no pin is deleted, not hedged. "Attackers could drain
funds" without a PoC showing a drain is not a sentence in this
report — it is a hypothesis, and hypotheses go in the round's
working notes, never in the submission.

## Numbers rule (v2)

Any impact claim needs a number or the explicit label
"unquantified — not measured". "Large amounts", "many users",
"significant funds", "massive loss" are not numbers and do not
go in the report. If the amount depends on chain state, state
the state (block number, TVL at that block) and the arithmetic.

## Duplicate-check rule (v2)

"Not a duplicate" is a claim and needs evidence: list the
search performed — program's disclosed reports consulted,
prior audit reports read (name + date), and the date of the
check. "Checked, no duplicate found" with no list of what was
checked is not a duplicate check.

## False-positive accounting (v2)

Every detector finding is listed with its verdict and a
one-line reason. No finding is silently dropped. A finding
dismissed as a false positive names the exact code fact that
kills it (line + reason), not a feeling ("looks safe").

## Errored-invocation rule (v2)

A sweep lists errored invocations apart from findings: count,
detector, file, and cause per errored invocation. An invocation
that errored never ran, so its silence says nothing about the
code it was meant to cover.

A report never states "0 findings" while any invocation
errored, unless the errors are listed in the same report. A
clean verdict covers only the invocations that ran; errored
invocations are excluded from it and named.

Why this rule exists: SSV r142 reported 0 findings while 4
invocations had errored with `missing or empty required field:
session_id` and never ran (`ClusterLib` and `SSVClusters` under
rounding; `SSVNetworkViews` and `SSVStaking` under
access-control; `docs/detection-scorecard-v1.md`, "Sharpest
results"). Those 4 invocations now yield 5 findings, all false
positives. UsualM r140 reported 0 findings while 2 invocations
had errored the same way; the `solidity-unchecked-erc20-transfer`
detector now yields 4 findings on them, all false positives.

## Not-checked section (v2, mandatory)

Every audit report ends with an explicit "Not checked" list:
inherited dependencies taken as standard implementations,
deployed bytecode vs fetched source, out-of-scope contracts,
anything the audit did not touch. Silence about an unchecked
area is not allowed — the reader must know the boundary.
The scope-completeness checklist below records, per audit,
whether each of these areas was checked and how; a "Not
checked" entry with no matching checklist line is incomplete.

## Scope-completeness checklist (v2, mandatory for every audit)

Fill in for each audit, in the round report, next to the
"Not checked" list. Every line takes a concrete answer, never
a blank:

- **Deployed bytecode vs source** — compared / not compared.
  If compared: method (tool and command), contracts compared,
  block number, result (match, or mismatch with file:line).
  If not compared: the reason, in one sentence.
- **Test files swept** — count of test and mock files swept,
  detector set run, invocations, findings, verdict per finding.
  If a test file was not swept: name it and give the reason,
  in one sentence. A test file that encodes intended behavior
  is read where it bears on a finding.
- **Read-only on-chain reads** — parameters read, values,
  block number, source (RPC or explorer). If no read was made:
  state that no on-chain read was made.
- **Off-chain boundary** — what was left out (daemon, website,
  governance, operators) and why it sits outside this audit.

An audit with a blank line in this checklist is incomplete:
the reader cannot tell whether an area was checked clean or
never touched.

## Length rule (v2)

Finding prose — excluding code excerpts and PoC output — is at
most 600 words. If it needs more, it is probably two findings:
split it. Shorter and sharper beats longer and watery; cut any
sentence the finding does not need.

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
  plainly, once. Never stack hedges ("could potentially
  possibly allow").
- **Banned phrases (v2) — search the report for each before
  submitting; any hit is rewritten or deleted:** "it is
  important to note", "in conclusion", "additionally",
  "furthermore", "delve", "robust", "seamless",
  "cutting-edge", "plays a crucial role", "a wide range of",
  "various", "significantly", "in today's", "delve into",
  "leverage", "utilize" (use "use"), "in order to" (use "to").
- **No AI self-reference (v2):** never mention AI, models, or
  automation in the report, and never name the tools used.
  The report reads as one researcher's work.
- **No tool output pasted raw (v2):** detector output is
  digested into verdicts with reasons; raw JSON/logs go in
  the round's working files, never in the submission.

## Pre-submit checklist (v2, mechanical — all must pass)

Before any report leaves, the coordinator ticks each item:

1. [ ] Every factual sentence has a pin (file:line, PoC output,
    or number). Unpinned claims deleted.
2. [ ] No banned phrase appears (searched, not eyeballed).
3. [ ] Severity quotes the program's definition and maps each
    element to evidence.
4. [ ] PoC rerun from a clean state; commands, inputs, outputs
    match the report verbatim.
5. [ ] Duplicate check performed and its search listed.
6. [ ] Every detector finding listed with verdict + reason.
7. [ ] "Not checked" section present.
8. [ ] Finding prose ≤ 600 words (excluding code/PoC output).
9. [ ] Payout address appears ONLY in the submission email,
    nowhere in the repo.
10. [ ] No emoji, no hype, no self-praise, no AI mention.
11. [ ] Scope-completeness checklist filled in: every line
    answered (compared / not compared, counts, values,
    boundary).
12. [ ] Errored invocations listed apart (count + cause per
    invocation), or zero invocations errored. No "0 findings"
    claim stands while any invocation errored unlisted.
13. [ ] Variant annotations reviewed and discarded: if
    `scripts/track_c_draft_annotate.py` was run while drafting,
    its `<draft>.variants.md` annotation file has been read by a
    human, any adopted wording rewritten and re-pinned by hand,
    and the annotation file deleted. No variant text, and no
    mention of the annotation step, appears in the report. If
    the tool was not run, this item is ticked as not applicable.
14. [ ] Pre-draft gate passed on the draft text (round 237,
    ledger round 256): `validatePreDraftGate`
    (`src/analysis/pre-draft-gate.js`) returns ok — reachable
    sequence pinned step by step with a stated precondition,
    duplicate check naming sources searched + quoted terms +
    date + result with no unread source admitted, the mandatory
    prior-audit duplicate ledger
    (`src/analysis/audit-duplicate-check.js`: recorded search
    query + sources + date per contract/function/line, ledger
    entries pinned per program/auditor/date/contract/function/
    file/lines/conclusion/relation/URL-source, verdict
    covered-distinct or no-coverage-found — duplicate and
    unverified, including no ledger supplied, fail closed), and
    an explicit `Verdict: confirmed` line. A draft that fails
    the gate is not polished or submitted; the r234 Exponent
    draft and its Certora L-02 ledger are the fixtures that
    must fail. Round 322 adds the second gate outcome below:
    a `source-proven, runtime-unconfirmed` draft that passes
    its entry checks is `gatePassed`, never submit-ready, and
    leaves only on a separate explicit user word.

## Optional drafting aid (round 197)

While drafting, the operator MAY run
`scripts/track_c_draft_annotate.py --draft <draft.md>
--finding-file <finding.json>` for alternative title/summary/
impact phrasings of one confirmed finding. Default OFF: without
`--nim-draft` it only prints the prompt it would send and writes
nothing. With `--nim-draft` the variants land in a separate
`<draft>.variants.md` annotation file — never in the draft, which
the tool never modifies (sha256 checked before/after) — flagged
against this standard's banned phrases and no-AI-mention rule.
Variants are advisory: adopted wording is rewritten and re-pinned
by hand, the annotation is deleted, and checklist item 13 records
that this happened. Nothing about the aid appears in the report.

## Source-proven, runtime-unconfirmed (round 322)

One verdict class sits between confirmed and needs-evidence:
the reachable sequence is proven from pinned source and a lab
model PoC, but a named runtime condition is explicitly
untested (the Keeper TON Connect shape, r319). The draft
carries `Verdict: source-proven, runtime-unconfirmed` and
must pass `validatePreDraftGate` entry checks: pinned
reachable sequence, lab model PoC with controls and an
observed outcome, duplicate check scoped to public sources
with private duplicate status stated unknown, the r256
ledger, and an explicit untested runtime falsifier stating
the condition that would kill the claim.

Claim discipline for this class is mechanical. The report
body states runtime is not confirmed and names the
falsifier. It never claims "confirmed", device-verified or
device-tested, production exploitability, or submit-ready.
Severity may be assessed against the program's own
definition, quoted verbatim, as an assessment — not as a
measured runtime result. Symmetrically, a `confirmed` draft
that admits runtime is unconfirmed is rejected by the gate
and downgraded to this class.

Passing entry is `gatePassed`, never submit-ready. Sending
or submitting a report in this class requires a separate
explicit user word, every time; the verdict authorises
nothing by itself. Full definition:
`docs/source-proven-runtime-unconfirmed-r322.md`.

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
