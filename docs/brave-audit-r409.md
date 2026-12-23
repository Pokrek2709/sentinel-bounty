# Brave larger-repo audit, first set — r409 (2026-12-23)

Batch r409–r411. Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email,
submit, scanner, commit, or push. Minified/vendor/generated/
data blobs excluded; swept subsets stated honestly.

## Repos chosen

- `brave-intl/publishers` @ `245607d` (2026-12-22) —
  creators.brave.com platform, Rails + React (1,082 files /
  55,468 lines swept).
- `brave/pagegraph-crawl` @ `62bde34` (2026-12-07) — PageGraph
  crawl CLI (31 files / 3,936 lines, including `built/`, the
  compiled duplicate of `src/`).
- `brave/omaha` @ `3c78eb7` (2026-12-10) — Windows updater
  (Omaha fork). Swept subset only: 56 files / 9,840 lines
  (Python/Go/JS); the C++ core (~1,111 .cc/.cpp/.h files) is
  outside detector reach and got only bounded manual review.

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393): **31,563 invocations, 217 findings, all false
positives** on triage — publishers 126 (50 insecure-transport,
mostly http URLs in views/tests; 43 hardcoded-credential,
mostly test fixtures; innerHTML/Object.assign/fetch in its
own JS); pagegraph-crawl 32 (path-traversal on operator-path
fs streams, prototype-pollution keywords, Math.random link
choice, regex `.exec` read as dangerous-call); omaha 59 (43
insecure-transport in build/certificate tooling, eval/command
in build scripts).

Manual review of the valuable paths, tested-negative:

- Publishers site-channel verification fetches through
  `SsrfFilter.get` with non-local redirects refused
  (`lib/publishers/fetch.rb`).
- Admin sorting is column/direction allowlisted
  (`app/controllers/admin_controller.rb:21-27`); remaining
  order clauses go through `sanitize_sql_for_order`.
- Public channel API refuses unverified channels, closing the
  spoofed contribution-page/wallet path
  (`app/controllers/api/nextv1/public_channel_controller.rb`).
- TOTP verification uses bounded drift plus
  `after: last_logged_in_at` anti-replay
  (`app/controllers/totp_authentications_controller.rb`);
  no `permit!` anywhere in app/lib.
- Pagegraph output filenames sanitize `\W` to `_`
  (`src/brave/files.ts:14-17`); binary and paths are the CLI
  operator's own.
- Omaha verifies Authenticode signatures with expected
  public-key hash pinning
  (`omaha/base/signaturevalidator.cc:436-469`).

Below-gate observations (2): (1) `eval(line)` over local
installer config files at build time
(`omaha/installers/tag_meta_installers.py:91`,
`omaha/standalone/standalone_installer.py:87`) — operator-owned
build input, no attacker path. (2) Publishers renders
`*_html_safe` flash values raw in layouts — server-set flash
only, no proven user-input path. Public duplicate check:
disclosed advisories are browser CVEs and old upstream Omaha
CVEs (e.g. CVE-2023-7261), none matching these repos' current
source; private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (publishers auth/OmniAuth/TOTP
source; publishers site-channel fetch + public API; publishers
admin sort/SQL/template surface; pagegraph-crawl CLI
paths/binary; detector sweep + public duplicate check across
all three), 3 unreachable (live creators service/deployment —
no live hunting this round; full Omaha C++ core + Windows
runtime — subset only, stated above; private duplicate
status). 0 candidates above the gate, 2 below-gate
observations. Honestly empty for the audited subsets at source
level; the Brave program as a whole is not honestly empty, so
no checkmark. No draft, email, or submit.
