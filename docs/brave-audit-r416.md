# Brave brave-browser audit — r416 (2026-12-23)

Single-repo round: `brave/brave-browser` alone, ahead of a
separate `brave-core` round (r417). Same HackerOne scope as
r385–r393 (non-fork, non-deprecated/archived repos under
github.com/brave and brave-intl; Chromium upstream out; PoC
required). Shallow clone (`--depth 1`) + sweep of public
source under standing authorization; code stayed in the
local lab and was read as text only; no live hunting,
account, email, submit, or scanner.

## Repo

- `brave/brave-browser` @ `f4ac287` (2026-12-23, version
  1.104.17) — 27 files, 1.2 MB excluding `.git`. This repo
  is not a build wrapper: the README states it is not
  needed for building the browser and only holds issues,
  releases, and the wiki; source code lives in
  `brave/brave-core`. There is no `.gitmodules` or
  submodule pinning and no build/packaging/signing/update
  scripts; `package.json` is metadata only (18 lines, no
  scripts or dependencies). Contents: 5 GitHub Actions
  workflows, issue/PR templates, labeler config,
  CODEOWNERS, renovate config, 5 CHANGELOG files, LICENSE.

## Method and results

Detector sweep: 27 detectors over the 19 non-changelog
files (workflows/templates/config/README/package.json,
767 lines): **513 invocations, 0 findings**. Manual review,
tested-negative: all five workflows declare least-privilege
per-workflow permissions; all three third-party actions are
pinned by full SHA (`github/issue-labeler@c1b0f9f`,
`technote-space/assign-author@9558557`,
`nearform-actions/github-action-notify-twitter@b3fa623`);
no `pull_request_target`, no checkout of untrusted code,
and no direct `${{ }}` interpolation of issue/PR data into
`run:` blocks — the two shell workflows
(`autoclose-audit-issues`, `ignore-some-audit-findings`)
use quoted env vars, the latter gated on
`user.login == 'brave-builds'` plus the `bot/type/audit`
label and extracting the GHSA ID with a strict pattern.
Manual secret grep: only `secrets.*` references, no embedded
credentials; no `curl`/`wget`/`http://`.

Below-gate observations (2): (1) `tweet-nightly.yml:20`
interpolates the issue title and author login into the
official Twitter message — it requires a maintainer-applied
`release-notes/social` label and a closed issue, so the
impact is social-content injection, not code execution; the
third-party action receives four Twitter secrets but is
SHA-pinned. (2) `CODEOWNERS` still points at `lib/util.js`
and `lib/build.js`, which do not exist in the repo (stale,
hygiene only). Public duplicate check: the 1 Sep 2026
GitHub Actions workflow-injection campaign (Radware)
targeted 61 repos including `brave/brave-browser`; the
current source is hardened (env indirection, SHA pinning,
least-privilege permissions), so the direct-injection
pattern is no longer present, and a similar claim would
duplicate that disclosed campaign. Other Brave
advisories/CVEs are browser (brave-core) findings and do not
match this repo's contents. 0 candidates above the r237
gate.

## Denominator

8 groups: 5 tested-negative (workflows: injection,
permissions, pinning; absence of build/packaging/signing/
update/submodule surface; issue templates/labeler/
CODEOWNERS/renovate; detector sweep + manual secret grep;
public duplicate check), 3 unreachable (`brave-core`
content — separate round r417, including the actual
build/signing/update paths; live GitHub settings/secrets,
release artifacts/wiki, and the target workflow in
`brave/audit-config`; private HackerOne duplicate status).
Honestly empty at source level for `brave-browser` alone;
the Brave program as a whole is not honestly empty, so no
checkmark. No draft, email, or submit.
