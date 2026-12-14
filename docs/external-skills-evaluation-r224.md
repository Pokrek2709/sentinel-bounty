# External skills evaluation (round 224)

Five public AI-agent bug-bounty skill repositories, surfaced by an
X post, evaluated by reading only. No script, installer, or binary
from any of them was run; nothing was installed. Adoption means
reimplementing a valuable idea in our own words and code, with
attribution below — never copying bundles wholesale, and never
weakening Sentinel's bounds (local lab execution, no network
scanner, no live-target testing without program authorization,
submit only on the user's word, Track C + Web2 gates intact).

Evaluated at: Claude-BugHunter `48b07c8` (462 files),
Agentic-Bug-Hunter `82f4512` (454), cloudflare/security-audit-skill
`b76cf16` (615), netresearch/security-audit-skill `908a465` (106),
cdmx-in/security-review `a568a03` (50).

## Verdicts

| Repo | Licence | Verdict | Why |
|---|---|---|---|
| elementalsouls/Claude-BugHunter | MIT code, CC-BY content | adopt partly | Deep hunt-class library + triage gate + evidence hygiene; enterprise red-team / perimeter chains and payload tables are outside our bounds and largely duplicate our taxonomy |
| awarexone/Agentic-Bug-Hunter | MIT | adopt partly | Hunting/reporting rules overlap ours; sibling rule and kill-weak-fast are worth codifying; standalone scanner CLI, external recon tools, and provider-key plumbing rejected |
| cloudflare/security-audit-skill | MIT | adopt partly | Strongest audit method: independent second check, coverage ledger, variant/lifecycle/entry-point passes, baseline diff; multi-agent fleet cost model not adopted |
| netresearch/security-audit-skill | MIT code, CC-BY-SA content | adopt partly (ideas only) | OWASP/CWE checkpoint framing and PHP depth; content licence is share-alike so nothing copied; hooks/scripts not installed; our PHP detectors already cover much of it |
| cdmx-in/security-review | MIT | adopt partly | Scanner canary, suppression distrust, hostile-repo reading, ledger outside repo; scanner orchestration (Semgrep/ZAP/nuclei) rejected — Sentinel is not a scanner runner |

No repo was adopted whole. Every installer (`install.sh`,
plugin marketplace, `pipx`/`npx` paths), every external recon
tool (subfinder/httpx/nuclei/ffuf/nmap), every API-key or OAuth
flow, and every payload/chain table was rejected: they conflict
with the local-lab bound, the no-credential rule, or duplicate
capability we already measure.

## What was adopted (round 224)

Code, in `src/web2/hunting-kit.js` with tests in
`tests/web2-hunting-kit.test.js` (11/11):

- `validateFindingGate` — seven-question reportability gate
  (exploitable now, accepted impact, in-scope root cause,
  realistic privilege, not known/accepted, impact proven,
  not a known-invalid class); any "no" kills the candidate
  before report writing. Idea: Claude-BugHunter
  triage-validation, echoed by Agentic-Bug-Hunter rules.
- `validateScannerRun` — a clean scanner result is evidence
  only when a planted canary was detected in the same run and
  in-repo suppressions were reviewed by hand; otherwise the
  phase is `not-assessed`, never "0 hits"; findings without an
  independent second check are `unverified`. Ideas:
  cdmx-in canary + suppression distrust, Cloudflare second check.
- `validateCoverageLedger` — every planned unit/class ends in
  a terminal state (`checked-clean`, `checked-findings`,
  `not-assessed` with reason, `out-of-scope`); pending units
  block any coverage claim. Idea: Cloudflare coverage ledger.

Method, in `docs/web2-hunting-checklist-v1.md` §5: sibling /
variant pass after a confirmed finding, layer-ordering trap
(auth claims need a well-formed control), evidence hygiene
(HAR/PII redaction beyond headers), hostile-repo reading
(guards verified by implementation, never by comment), and
baseline-ledger diffing across rounds. Ideas: Agentic-Bug-Hunter
sibling rule, Claude-BugHunter layer-ordering + evidence
hygiene, cdmx-in hostile input, Cloudflare baseline/variant.

## Rejected, with reasons

- Enterprise/perimeter attack matrices (M365/Entra, Okta, VPN
  appliances, AD/C2 tradecraft): outside bug-bounty scope we
  hunt and outside local-lab bounds.
- Payload/bypass tables per class: our checklist bars proof at
  the smallest safe reproduction on own accounts; payload
  libraries push toward volume testing we prohibit.
- Scanner orchestration and DAST: Sentinel detectors are
  measured in-process; running third-party scanners against
  targets is a different risk decision, not taken here.
- Provider-key/OAuth plumbing and HackerOne MCP with tokens:
  credentials never leave our control.
- PHP checkpoint content verbatim: CC-BY-SA share-alike;
  framing noted, text not copied. Our PHP taint detectors
  (r151 family) already cover the main classes.
- Star counts and "trusted by" claims: marketing, not evidence;
  ignored in every verdict above.

## Remaining gaps (honest)

- Web2 checklist still unvalidated in a local lab (r221 note).
- No live Web2 hunting experience yet; first candidate remains
  Hookdeck after its blackout, on the user's word.
- Variant/sibling pass is method text only; no automated
  variant search over code yet.
- Dependency-advisory reachability (Cloudflare deps pass) not
  adopted; would need a network step and its own approval.
