# Brave docs/config/list audit — r414 (2026-12-23)

Batch r412–r415 (docs/config/list repos, denominator-focused).
Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab and was read as text only; no live
hunting, account, email, submit, or scanner.

## Repos chosen

- `brave/audit-config` @ `63d7538` (2026-12-22) — audit
  suppression list for brave-core, 10 files (`config.json`:
  62 cargo + 87 npm ignore entries).
- `brave/renovate-config` @ `19502f6` (2026-12-18) — org
  Renovate presets, 13 files (4 preset JSON).
- `brave/adblock-lists` @ `2089b8a` (2026-12-23) — Shields
  filter lists, 55 files (~45,509 list lines, 4 Python
  scripts).

## Method and results

Detector sweep (27 detectors) over the 4 adblock-lists
Python files (365 lines): **108 invocations, 1 finding,
false positive** — tainted-py-ssrf on
`tools/validate_query_filter.py:28`, where the URL comes
from the operator's own `UTILS_URL` env var (default: raw
brave-core). Manual check: 0 secret patterns; adblock
workflows SHA-pinned and `contents: read` except the
scheduled sync; the uAssets sync script comments the
upstream rule out (anchored prefix) rather than activating
an upstream scriptlet. audit-config workflow inputs pass
through env with case-pattern validation and JSON is built
via `jq -Rsa`; 16 suppression entries lack an issue link
(7 cargo, 9 npm) — documentation debt, not a vulnerability.

Below-gate observations (3): (1) the Renovate preset
`automerge` + `autoApprove` for actions/github/aws-actions
patch/minor/pin updates after >7 days current age and
14-day release age — documented design; an attacker must
first compromise upstream. (2) `validate_json.yml` uses
unpinned `docker://orrosenblatt/validate-json-action:latest`
on pull_request (contents:read token, no secrets).
(3) renovate-config's test workflow runs unpinned
`pnpm dlx --package renovate` on pull_request
(contents:read), although package.json pins renovate
45.20.1. Public duplicate check: upstream Renovate CVEs
(preset env/hostRules bypass, SSRF) are fixed above
44.60.1 and this preset contains no env/hostRules; a public
adblock-lists scan shows only generic signals of the same
class as the observations above. 0 candidates above the
r237 gate.

## Denominator

8 groups: 5 tested-negative (suppression list +
audit-config workflows; Renovate presets; adblock lists +
scripts + workflows; detector sweep + manual secret check;
public duplicate check), 3 unreachable (live brave-core/
Shields consumers and the org Renovate runner;
brave-core/browser surface; private duplicate status).
Honestly empty at source/config/list level for the three
repos audited; the Brave program as a whole is not honestly
empty, so no checkmark. No draft, email, or submit.
