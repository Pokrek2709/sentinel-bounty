# Brave docs/config/list audit — r412 (2026-12-23)

Batch r412–r415 (docs/config/list repos, denominator-focused).
Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab and was read as text only; no live
hunting, account, email, submit, or scanner.

## Repos chosen

- `brave-intl/renovate-config` @ `88141da` (2024-06-08) —
  Renovate preset, 1 file (`default.json` extends
  `local>brave/renovate-config`).
- `brave/devops-github-workflows` @ `9286afc` (2026-11-02) —
  reusable workflow cleaning S3 PR-deploy prefixes, 3 files.
- `brave/workflows` @ `0c8fbf3` (2026-12-14) — org-wide
  workflows, 12 files (10 workflow YAML).

## Method and results

No sweepable code files in any repo: detector sweep
**0 invocations, 0 findings** (honestly empty, not proof of
clean code). Manual secret/unsafe-config check across all
tracked files: 0 secret patterns, 0 `pull_request_target`,
0 `write-all`, 0 `github.event` interpolation into `run:`,
0 curl-pipe-shell. Tested-negative: cleanup_buckets uses
argument-array `exec.exec` (no shell), PR numbers come from
a `pr-(\d+)` regex only, bucket/role arrive as caller
secrets, actions are SHA-pinned; org workflows mostly run
`permissions: {}` on schedule/dispatch; copy-repo-secrets is
schedule/dispatch-only with quoted env expansion.

Below-gate observations (2): (1) nine `uses:` in
brave/workflows pin `@main` (`brave/security-action/*`,
`brave/pull-merge`) while receiving org secrets (GitHub/Slack
tokens, LLM API keys, an AWS IAM role ARN) — same-org
supply-chain trust; an attacker must first compromise those
repos, not reachable from this source alone. (2) pull-merge
runs on `pull_request` with `pull-requests: write` +
`id-token: write` and LLM keys — fork PRs receive no
secrets and same-repo authors are already trusted. Public
duplicate check: no advisory matches these three repos
(generic Actions-hardening results only); private duplicate
status remains unknowable. 0 candidates above the r237 gate.

## Denominator

8 groups: 5 tested-negative (renovate-intl preset; S3
cleanup reusable workflow; 10 org workflows; manual
secret/unsafe-config check; public duplicate check),
3 unreachable (live org settings/caller workflows incl.
brave/security-action and brave/pull-merge internals;
brave-core/browser surface; private duplicate status).
Honestly empty at source/config level for the three repos
audited; the Brave program as a whole is not honestly
empty, so no checkmark. No draft, email, or submit.
