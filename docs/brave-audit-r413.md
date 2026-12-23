# Brave docs/config/list audit — r413 (2026-12-23)

Batch r412–r415 (docs/config/list repos, denominator-focused).
Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab and was read as text only; no live
hunting, account, email, submit, or scanner.

## Repos chosen

- `brave/brave-news` @ `1dd5a4a` (2024-08-15) — RSS feed
  list, 4 files (`feeds.json`: 1,032 feeds, 1,027 https,
  5 http).
- `brave/brave-search-skills` @ `f6ca7fe` (2026-12-07) —
  agent skills for the Brave Search API, 23 files
  (16 Markdown skill/docs files).
- `brave/goggles-quickstart` @ `e83e5c2` (2026-04-22) —
  example search-ranking Goggles, 14 files (8 `.goggle`).

## Method and results

No sweepable code files: detector sweep **0 invocations,
0 findings** (honestly empty). Manual secret/unsafe-config
check: API-key pattern hits are "your-key" placeholders in
docs; the user's key is sent only as `X-Subscription-Token`
to `api.search.brave.com`; validate/release workflows are
`contents: read` with SHA-pinned actions, and the release
version is semver-regex-validated before publish. Goggles
are plain-text ranking rules. All three tested-negative.

Below-gate observations (2): (1) the bx skill instructs
agents to install its binary via
`curl -fsSL .../brave-search-cli/main/scripts/install.sh | sh`
(`skills/bx/SKILL.md:8,18`) — unpinned pipe-to-shell from
the official repo, consented to by the skill user, not an
attacker path from this source. (2) Five brave-news feeds
still use `http://` — feed integrity depends on the browser
consumer; no impact is provable from this list repo. Public
duplicate check: the disclosed Brave News `chrome:` URL
report (HackerOne #1819668, resolved) is a browser-consumer
bug, not a `feeds.json` flaw; no advisory matches
search-skills or goggles-quickstart. 0 candidates above
the r237 gate.

## Denominator

8 groups: 5 tested-negative (feed list; skill instructions
+ their workflows; goggle rules; manual secret/unsafe-config
check; public duplicate check), 3 unreachable (live Brave
News/Search API/Goggles consumers incl. brave-core; the
bx/brave-search-cli binary outside this repo; private
duplicate status). Honestly empty at source/docs/list level
for the three repos audited; the Brave program as a whole
is not honestly empty, so no checkmark. No draft, email,
or submit.
