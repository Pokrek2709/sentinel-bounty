# Brave small-repo audit, eleventh set — r396 (2026-12-23)

Operator batch r394–r396. Same HackerOne scope as r385–r395
(non-fork, non-deprecated/archived repos under github.com/brave
and brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email, or
submit. The thirty r385–r395 repos were not repeated.

## Repos chosen

- `brave/vol` @ `89ae02d` (2026-11-03) — tag-based EBS
  volume/snapshot management tool (Python, 785 lines, no file
  extension — outside the sweep set, reviewed manually in
  full).
- `brave/p3a-config` @ `c0dff28` (2026-12-07) — P3A metric
  configuration and manifest builder (2 files / 467 lines
  swept).
- `brave/install.sh` @ `4e931b0` (2026-04-14) — Brave Linux
  installer via the OS package manager (shell, 147 lines —
  outside the sweep extension set, reviewed manually in full).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r395; vendor, node_modules, testdata excluded):
**54 invocations, 4 findings, all false positives** on triage,
all in p3a-config (dangerous-call on `yaml.load` of the repo's
own metric files, path-traversal on metrics-directory
readdir/readFile, prototype-pollution keyword on metric-name
assignment). vol and install.sh contributed 0 invocations
(extensions outside the sweep set) and were covered by full
manual review instead.

Manual review of the valuable paths, tested-negative:

- install.sh allowlist-validates FLAVOR/CHANNEL before
  interpolating them into URLs/package names and fetches the
  keyring/repo over HTTPS (`install.sh:31-42,63-68`).
- vol uses an IMDSv2 token (`vol:368-375`), argument-array
  subprocess with no shell for sudo mkfs/mount
  (`vol:194-198,555-598`), refuses to run as root, and rejects
  wildcard tags for attach/snapshot (`vol:764-785`).
- p3a-config validates YAML against strict zod schemas before
  writing the manifest (`build.mjs:96-135,137-162`).

Below-gate observations (2): (1) the install.sh zypper path
uses `--gpg-auto-import-keys` and the pacman path can install
an AUR package via a helper (`install.sh:91-98,103`) —
first-use trust in the repo key / AUR package inside a
user-consented install, not a proven attacker path. (2)
`vol clean` accepts wildcard tags and deletes matching
volumes/snapshots, with interactive confirmation only when
`-i` is passed (`vol:708-730`) — the operator's own AWS
credentials on their own account, by design for a CI tool.
Public duplicate check: disclosed advisories are browser /
old P3A CVEs, none matching these repos' current source;
private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (vol EBS/mount source; p3a-config
builder source; install.sh installer source; detector sweep
plus full manual review of the two unswept repos; public
duplicate check), 3 unreachable (live AWS account/deployment —
no live hunting this round; brave-core/browser surface — out
of this round's small-repo scope; private duplicate status).
0 candidates above the gate, 2 below-gate observations.
Honestly empty for the three repos audited at source level
(33 Brave small repos audited across r385–r396); the Brave
program as a whole is not honestly empty, so no checkmark.
No draft, email, or submit.
