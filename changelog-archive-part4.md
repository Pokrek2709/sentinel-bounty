# Changelog archive part 4 (verbatim)

Detail file for `CHANGELOG.md`, moved verbatim in round 380 (2026-12-21) restructuring on top of r378. Entries are round snapshots; current state in `CHANGELOG.md` / `SKILL.md` wins on any conflict. Range: [0.2.0] — 2026-11-28 … Report stats class resolution (round 78, 2026-11-26).

## [0.2.0] — 2026-11-28

The second tagged release. It covers rounds 91–98; round 92 made no code
change (Windows log verification only) and has no entry.

### Round 98: F0/F1 release packaging + local operator sessions (2026-11-28)

- Release packaging: the CHANGELOG is restructured into release
  sections — `## [0.2.0]` (rounds 91–98, this entry), `## [0.1.0]`
  (rounds 34–90, the first tagged release on `c4c9060`), and the
  pre-release baseline (rounds 1–32, retitled from the `[1.0.0]`
  label that predated the tag line and was never a tagged release;
  head commit `f42c61b` verified present in history after the
  clone was deepened). Entries moved verbatim; `package.json`
  `version` aligns to the release line (`1.0.0` → `0.2.0`) and
  the new `docs/release-process-v1.md` records how a release is
  cut, the numbering rules (MINOR for capability, PATCH for
  fixes, MAJOR stays 0 until the Meta items and a first real
  fetch are done), and why the other `1.0.0` numbers in the repo
  (tool-config schema, check-env report format, `POLICY_VERSION`)
  are not release versions. Tag `v0.2.0` (annotated) on the
  round-98 commit.
- `verify-install` is strengthened from 7 checks to 10:
  `cli-syntax` (the entrypoint must parse as JavaScript —
  `node --check`, never executed, writes nothing; absence is
  `cli-reachable`'s failure, not this check's),
  `skill-copies-identical` (both SKILL.md copies byte-identical;
  a single-copy install passes vacuously), and
  `operator-sessions` (the new session store must parse and be
  valid). The stale "seventh check" wording in SKILL.md, the
  docs index, and the repo README now names the ten checks.
- Local operator sessions (`src/policy/operator-sessions.js`,
  new `sentinel session start/heartbeat/list/status/revoke/rotate`,
  21 tests): a bounded token (48-hex, returned once, stored only
  as its SHA-256 hash), a heartbeat proving liveness, a lease
  (default 30 minutes, max 2 hours — a lapsed lease cannot be
  revived), a TTL (default 8 hours, max 24 hours, never extended
  by heartbeat or rotation), and revocation (final, idempotent).
  Start and rotate are refused while the kill switch is armed;
  revoke, heartbeat, list, and status work while armed.
  `sentinel fetch --session-token <token>` binds a fetch to a
  live session, validated after the fetch context resolves and
  before the approval step, so a dead session never burns a
  one-time approval token; the binding is audited as
  `PUBLIC_FETCH_SESSION_BOUND` (metadata only). A fetch without
  `--session-token` behaves exactly as before. No Meta service is
  involved — a session is local liveness, not platform identity.
  See `docs/operator-sessions-v1.md`.
- What remains, recorded as ceilings rather than chased: F0's
  official manifest/registry and F1's official API, quotas, and
  native identity all need Meta (final stage); F4's first real
  fetch needs the user's word, a registered target, and a
  verified authorization reference.

### Round 97: Close F2/F3/F7/F8 tails — edge tests, one matcher fix, stale docs (2026-11-28)

- F2 (environment checker): five untested branches found by
  inspection and pinned by tests, no production change — the Node
  floor constant now has a drift-guard test against `package.json`
  `engines` (the round-41 claim that the mirror was "covered by a
  test" was true of the floor behavior, not of the mirror itself);
  `detectMuseEnvironment`'s `MUSE_` marker branch;
  `checkFirstAvailableCommand`'s all-fail branches (all-ENOENT →
  `unavailable`, mixed → `not_verified`); the `NOT_FOUND` code in
  `checkCommand`; and the `checkStorage` failure path (probe
  directory through a file → `unavailable`). 5 new tests
  (`tests/environment-checker.test.js`).
- F7 (reporting): the hyphen gap in `resolveEvidenceClass`
  (`src/analysis/validator.js`) is fixed — the matcher now treats
  hyphens as spaces on both sides, so `sql-injection` resolves to
  `sql injection` instead of staying its own class, and the same
  fix applies to the per-class evidence checklist (same function).
  One existing test expectation was updated deliberately
  (`tests/report-stats.test.js`: `sql-injection` now resolves),
  with new hyphen cases in the stats and evidence-checklist
  tests. `docs/reporting-v1.md` no longer says "markdown and JSON
  only" (six formats exist) and `docs/report-stats-v1.md` records
  the gap as closed.
- F3 (scope manager) and F8 (testing & release): docs only. The
  open items in `docs/scope-explain-v1.md` and the "does not do"
  list in `docs/scope-manage-v1.md` were stale since rounds 53–54
  (scope add/remove/list and `default_excluded_paths` all exist)
  and now record themselves as closed.
  `docs/github-prototype-readiness.md` no longer claims no CLI
  command resolves hosts or sends HTTP requests (the gated
  `sentinel fetch` from rounds 93–94 does both, under
  registration + preview + explicit approval), and
  `docs/implementation-status.md` carries a dated 2026-11-28
  addendum over the preserved 2026-11-21 snapshot (public-target
  support exists, gated; Windows CI is green).
- What remains, recorded as ceilings rather than chased: F2's Muse
  attestation and skill-invocation verification and F3's
  Meta-side ceiling (official manifest, quotas, native identity);
  F7's HackerOne/Bugcrowd templates, still not verified against
  the live platforms' forms; F8's official Muse skill release.
  No behavior change to any CLI command surface; both SKILL.md
  copies unchanged.

### Round 96: F6 policy hardening (2026-11-28)

- Enforcement gap, found by this round and fixed: the
  conservative semantic dedup pass (`semanticDedupeFindings`,
  round 48) had no production caller — `sentinel report`
  rendered duplicate findings, and a report with two
  identical findings failed its own `report validate` with
  `REPORT_VALIDATE_DUPLICATE_FINDING_ID`. `enforceReportPolicies`
  (`src/analysis/policies.js`) is now the single enforcement
  entry point for report generation from raw findings:
  false-positive exclusion first, then the conservative
  semantic dedup pass, in `sentinel report` (`bin/sentinel.js`
  `runReport`). `generateReport` itself is untouched, so
  report transformations keep whatever a stored report
  already carries.
- Order is load-bearing and pinned by tests: exclusion first
  means a valid finding can never absorb a false_positive's
  evidence by merging, and a false_positive can never survive
  inside a merged valid finding. Dedup never merges across
  rule verdicts, even with `--include-false-positives` — two
  findings with different rule verdicts carry different
  triage states, and merging them would let input order pick
  the surviving verdict. The four merge conditions are
  unchanged (the pass itself is untouched); the verdict
  partition is composition, not a fifth condition. The
  semantic pass runs directly, not after the exact-key
  dedup — exact-first would silently drop findings the
  conservative rule refuses to merge.
- Second gap, found by the AST end-to-end test and fixed:
  the evidence-entry canonicalization only recognized the
  classic `{request, response, notes}` shape, so findings
  whose evidence carries other fields — the round-95 AST
  detector's `{type, sink, kind, line, column, call, taint}`
  entries — could never satisfy rule (d), and the policy
  silently did not apply to a whole detector class. The
  canonicalization now falls back to the full entry (sorted
  keys, `full:` prefix) when none of the three classic
  subfields is present, counting only when the entry carries
  at least one non-empty string leaf. Classic entries are
  unchanged. The fallback also fixes the evidence union in
  `mergeFindingGroup`, which collapsed distinct AST entries
  onto one key. `merged_from` is now an id set (two members
  sharing one deterministic id list it once).
- Policy versioning (`docs/policy-versioning-v1.md`):
  `POLICY_VERSION = '1.0.0'` tracks the decision set
  (MAJOR = a decision changed, needs a user decision;
  MINOR/PATCH = enforcement or doc changes, no bump), and
  `sentinel policy [--json]` prints the active version and
  the five decisions (read-only). The stderr notes on
  report generation carry the version, so a run's
  enforcement is auditable from its own output. No flag,
  environment variable, or config file can change a
  decision — a code search finds only the constants, their
  tests, and their docs.
- End-to-end proof: `sentinel detect --detector
  tainted-deserialize` over a batch of two identical
  records yields two findings (detect stays raw by design),
  and `sentinel report` merges them into one finding whose
  report passes `report validate`. AI-verdict disagreement
  is proven at the CLI level both ways with the class
  verifier fixture: a rule-valid finding with an AI
  false_positive is kept with the advisory verdict
  recorded, and a rule-false_positive finding with an AI
  valid is still excluded. 16 new tests
  (`tests/policies-f6-enforcement.test.js`).

### Round 95: F5 parser/taint scoping + first AST-based detector (2026-11-28)

- The regex detector set is now extended by a parser: new
  `docs/parser-taint-scope-v1.md` scopes what regex cannot
  do and why (code vs prose, aliased calls, taint,
  cross-function flow), the approach (hand-written
  stdlib-only JavaScript subset parser — tokenizer +
  recursive descent — plus intra-procedural taint), and
  the deliberate limits (JavaScript only,
  intra-procedural, no sanitizer modeling, no import
  resolution, subset grammar that fails loudly instead of
  scanning approximately).
- Dependency decision (documented, not a blocker): Acorn
  was evaluated and NOT adopted this round — the skill
  installs and verifies offline, every module is
  stdlib-only, and the prototype's single class does not
  need a full grammar. Vendored Acorn remains the upgrade
  path if the grammar outgrows the subset or a second
  language is added.
- Sixth real detector `tainted-deserialize` (new
  `src/detection/js-parser.js`,
  `src/detection/tainted-deserialize.js`, 18 tests):
  unsafe deserialization sinks in JavaScript (yaml.load,
  YAML.load, yaml.loadAll, unserialize) reported only
  when the regex detector cannot see them — a direct call
  with a tainted first argument (function parameters and
  `process.argv` are sources; taint flows through
  assignments, members, templates, binary/conditional,
  arrays/objects; branch joins are OR) or an aliased call
  (`const l = yaml.load`, `const { load } = yaml`,
  `yaml['load']`) with any first argument. A direct call
  with a clean argument is not reported (the regex
  detector already flags it); sink text in a comment or
  a string is never a finding; parse failures skip the
  record with a positioned error and never fall back to
  regex. Findings carry only the sink name, position,
  and a taint chain of identifier names — never a literal
  value or source line. Registered in
  `src/detection/detector.js` and the `sentinel detect`
  CLI help; SKILL.md (both copies) updated. The CLI
  comment block also gains the insecure-transport
  sentence round 90 had omitted.
- `docs/detection-policy-v1.md` updated: the parser
  decision the policy left open is now made (round 95);
  the AI-verifier model choice and the public-target
  execution authorization remain open.

### Round 94: Public-fetch activation drill — E2E chain, refusal matrix, kill-switch drill (2026-11-28)

- The round-93 invocation path is drilled end to end with stub
  transport/resolver only (new
  `tests/public-fetch-activation-drill.test.js`, 8 tests):
  register → preview → mint → fetch, audit trail in order
  (`PUBLIC_TARGET_ADDED` → `PUBLIC_FETCH_APPROVAL_MINTED` →
  `PUBLIC_HTTP_REQUEST_ALLOWED` → `PUBLIC_HTTP_RESPONSE`), no
  token/body/reference in the audit log. The refusal matrix is
  replayed as a sequence: every gate refuses before any
  network, and a refusal decided before the token is read does
  not spend it — the same token still fetches afterwards.
  A refusal decided after the token is consumed (DNS failure;
  the adapter's kill-switch re-check) burns it.
- Kill-switch drill at every point in the chain, with the
  persistent kill switch in a real temp state directory:
  trigger before fetch refuses (`KILL_SWITCH_ACTIVE`, zero
  requests, zero DNS) and the token is NOT spent; minting is
  refused while armed; add/remove are refused while armed
  (`target list` still works); reset restores service and a
  token minted before the trigger, never spent, still within
  its TTL, still fetches after reset (documented semantics:
  the switch blocks use while armed, it does not revoke
  approvals). A trip between token consume and adapter run is
  refused by the adapter's own re-check (token burned, zero
  requests, worker registration never reached). A trigger
  mid-flight aborts a hanging request in ~160–220 ms with
  `PROCESS_FAILED` + `cancellation: 'KILL_SWITCH_ACTIVE'` —
  both via direct worker cancel and via the cross-instance
  poller. The CLI drill (register → mint → trigger →
  refusals → reset → CLI-minted token fetches at module level
  with stubs) proves the CLI-produced stores interoperate
  with the fetch path.
- Fix found by the drill: the adapter's in-flight abort detail
  (`cancellation: 'KILL_SWITCH_ACTIVE'`) was dropped by
  `runPublicFetch`, so a kill-switch abort looked like a bare
  `PROCESS_FAILED`; it is now propagated when present
  (additive only; the refusal reason stays the contract).
- Operator runbook: new
  `docs/public-fetch-activation-drill-v1.md` (activation chain
  table, what each refusal spends, kill-switch drill table,
  pre-trigger-token semantics), listed in `docs/README.md` and
  anchored in both SKILL.md copies.
- No real-target execution in this round: all fetch tests use
  stub transport/resolver; no CLI spawn test presents a valid
  token. Phase 4 moves to ~90%; what keeps F4 from 100% is a
  first real fetch against a real registered target, which
  needs the user's word, a registered target with a verified
  authorization reference, and the five activation
  requirements.

### Round 93: Public-fetch invocation path — `sentinel target` + `sentinel fetch` (2026-11-28)

- The user approved ("Boleh", 28 Nov ~02:01 WIB) the two-step
  invocation design proposed by the parent: register once, then
  invoke per request with explicit human approval. This round
  builds the CLI + activation verification + tests for it.
- `sentinel target add <host> --scope <path> --purpose <purpose>
  --auth-ref <reference>` registers a public target in the new
  `<state-dir>/public-targets.json` store (one host, one
  path-prefix scope, one purpose, one authorization reference;
  exact host only, no wildcards). A separate store was required
  because the scope schema cannot express a path-prefix
  allowlist (`allowed_urls` is validated but never enforced in
  scope evaluation). `target list` (read-only, never prints the
  reference) and `target remove` are added for symmetry with
  `scope`; add/remove are refused while the kill switch is
  armed; a conflicting re-add is refused
  (`PUBLIC_TARGET_ALREADY_REGISTERED`), an identical re-add is
  an idempotent no-op.
- `sentinel fetch --url <url>` is the ONLY command that invokes
  the public HTTP adapter: unregistered host refused outright,
  kill-switch and scope-prefix checks, preview (GET only, no
  headers/body/credentials, 5 s timeout, 1 MiB body cap), then
  explicit human approval — interactive YA confirmation
  (terminal only, no `--yes` flag) or a one-time token from
  `fetch --mint-approval` (5-minute TTL, bound to the exact
  URL/target/fingerprint, single-use, consumed before the
  adapter runs so a DNS failure still burns it; the store holds
  only the SHA-256 hash). The adapter then runs its own gate
  and never follows a redirect. The response body goes to the
  operator's stdout only, never to the audit log.
- The adapter result gained `contentLength` and `redirected`
  (both already recorded in the audit event; additive only).
  Lock files in the two new stores ensure the state directory
  first (a missing directory used to surface as a bogus
  `*_STORE_LOCKED`).
- No real-target execution in this round: all fetch tests use
  stub transport/resolver; no CLI spawn test presents a valid
  token. Phase 4 moves up (invocation path complete); the
  remaining F4 work is the end-to-end activation drill (roadmap
  round 94).

### Round 91: Windows run for c4c9060 diagnosed by name from the user-supplied log, test fixed (2026-11-28)

- The user supplied the Windows run log
  (`logs_124580440327.zip`, check suite 124580440327):
  run 46049522263 for head `c4c9060` (round 90), completed
  2026-11-27T18:27:37Z, conclusion `failure` — 905 tests,
  888 pass, 1 fail, 16 skipped. The single failing test is
  named in the log: `tests/environment-checker.test.js:71`
  ("checkTool without a runner still probes the real command
  (default runner)") — `docker --version` spawns but exits
  non-zero on the windows-2025-vs2026 runner, so the real
  probe reports `not_verified`, which the test's whitelist
  (`verified`/`unavailable`) did not accept.
- Fix (test-only, no production change): the whitelist now
  accepts `not_verified` as a legitimate real-probe outcome;
  the regression detector for the round-83 bug is the reason
  guard (`commandRunner is not a function`), which is
  unchanged. A new test pins the production behavior the
  failure relied on: a command that runs but exits non-zero
  is `not_verified`, never `unavailable` (which means "not
  found on PATH"). The log is preserved at
  `~/workspace/sentinel-bounty/windows-ci-logs/logs_124580440327-c4c9060/`.
  Whether the same test caused the three earlier red runs
  (`933e0e7`, `98f09cb`, `31df812`) is an unproven
  hypothesis — their logs were never supplied — and the
  confirmation is the next green Windows run, not this
  round's claim.

## [0.1.0] — 2026-11-28

The first tagged release, on the round-90 commit (`c4c9060`). It covers
rounds 34–90. Rounds 1–32 are narrated in the pre-release baseline below.

### Round 90: user decisions executed — asset_url scrub, F6 policies, fifth detector, public HTTP adapter groundwork, first release tag (2026-11-28)

- User decision 28 Nov 2026 ~01:03 WIB ("Semua yang di
  daftar"): the operator approved the whole pending-decision
  list at once. This round executes items 1–3 and 5 in full,
  item 4 (tagging) at the end, and records items 6–7 as still
  blocked/pending.
- `asset_url` is now scrubbed by `report anonymize`: the host
  maps to a deterministic `anon-<sha256(salt + ':' +
  host).slice(0, 12)>` value, scheme/port/path/query/fragment
  preserved, userinfo stripped, and a non-URL value passes
  through unchanged. The pinned test that asserted
  "asset_url is NOT scrubbed" is replaced by four tests
  (host mapping, userinfo strip, fallback non-URL, salt
  mapping). See `docs/report-anonymize-v1.md`.
- Phase 6 policies v1 (`src/analysis/policies.js`,
  `docs/policies-f6-v1.md`): semantic dedup is
  `conservative`, rule-verdict false positives are
  `exclude-from-reports` (opt back in with
  `--include-false-positives` on `--finding`/`--findings`;
  when every finding is excluded the report fails with
  `REPORT_ALL_FINDINGS_FALSE_POSITIVE` and a stderr note),
  AI verdicts are advisory-only and never override the rule
  verdict (`AI_VERDICT_OVERRIDE=false`), detection is NOT
  auto-run and detectors are NOT async. The false-positive
  exclusion is the only policy that changes runtime behavior;
  the rest pins behavior that already existed.
- F5's fifth real detector: `insecure-transport`
  (`src/detection/insecure-transport.js`, registered as the
  built-in `--detector insecure-transport`). It scans the
  `content` string of an operator-supplied local input record
  for cleartext HTTP URLs (carrying only `http://<host>`,
  never path/query/userinfo; loopback never matches) and
  disabled TLS verification, one finding per distinct call
  site, never executing the code it scans. The detection
  policy (`docs/detection-policy-v1.md`) declares the
  detector set complete for the synchronous regex approach:
  SQL/template/LDAP/XPath need a parser, path traversal /
  SSRF / open redirect / XXE / ReDoS need taint, and key
  management / certificate validation / password-storage are
  outside call-site reach; auto-run is NO and async is NO.
- Public HTTP adapter groundwork
  (`src/http/public-http-adapter.js`,
  `docs/public-http-adapter-v1.md`): a GET-only adapter for
  public targets mirroring the local adapter, with a
  public-hostname rule, an authorization-reference match
  against the registered target
  (`TargetRegistry.getAuthorizationReference`), and a
  post-approval DNS resolution that refuses non-public
  addresses (SSRF guard, including 169.254.169.254). Tests
  use a stub transport and a stub resolver only; no CLI
  command invokes the adapter yet and nothing runs against
  a real target — the activation requirements stand.
- Windows run verdict for the round-89 commit `31df812`
  (round 90, part 6): run 46042520416 completed
  2026-11-27T17:59:36Z with conclusion `failure` — job `test`
  failed at step `Run npm test` (~34 s; setup, checkout,
  setup-node all success). The failing test name is not
  retrievable (log download 403), so no fix was attempted;
  this is the third unexplained red run, and the flake
  hypothesis is weakening.
- First release tag `v0.1.0` (annotated) on the round-90
  commit: pre-1.0 because the Meta integration items and the
  public-adapter invocation path are still outstanding and
  three Windows runs are red and unexplained.

### Second real detector: dangerous-call over local text (round 87, 2026-11-27)

- Windows run verdict for the round-86 commit `4c10a44`
  (round 87, part 1): run 45984432990 completed
  2026-11-27T10:43:01Z with conclusion `success` — job `test`
  success, every step success including `Run npm test`. This is
  the third green Windows run in the project's history (after
  run 45881977604 for `d2d1991` and run 45884755893 for
  `82d68d4`) and the first green run for the round-86 commit
  itself, so the round-86 detector change causes no Windows
  regression. The red `933e0e7` run stays unexplained (the
  failing test name is still unknown, log download 403) and no
  fix was attempted; it is now sandwiched between three green
  runs on the same suite.
- F5's second real detector: `dangerous-call`
  (`src/detection/dangerous-call.js`, registered as the
  built-in `--detector dangerous-call` alongside `stub` and
  `secret-scan`; CLI help and `runDetect` comment updated).
  It scans the `content` string of an operator-supplied local
  input record for six risky code-sink patterns (eval, the
  Function constructor, command execution, innerHTML
  assignment, document.write, unsafe deserialization) and
  reports one finding per distinct call site (pattern, line,
  column, match) in four classes — code injection (CWE-94,
  high), OS command injection (CWE-78, high), cross-site
  scripting (CWE-79, medium), insecure deserialization
  (CWE-502, high) — confidence `potential`, never executing
  the code it scans. No network, no scanner, no target; the
  detector only ever sees text the operator hands it. Safety
  properties, all tested: a finding carries only the matched
  call text (never the whole source line, which could hold
  adjacent sensitive data); `finding_id` is deterministic
  (`dangerous-call-` + SHA-256 of pattern + line + column +
  match, first 16 hex); one finding per call site with the
  first occurrence line and column; at most 100 findings per
  record with the truncation recorded in `errors`, never
  silent; content over 1,000,000 characters is skipped; a
  record without usable content is counted in `skipped`,
  never thrown; batch records follow the stub convention
  (batch `tool` forced as `discovery_tool`). The detect →
  validate → dedupe → report pipeline is proven end to end by
  test (XSS and deserialization findings validate as
  `needs_evidence` — their checklists require a `response_log`
  / `evidence_notes` — and the JSON report carries the
  per-finding evidence checklist; code injection and OS
  command injection have no dedicated checklist class and
  resolve to the generic checklist). 15 new tests
  (`tests/dangerous-call.test.js`); see
  `docs/detection-dangerous-call-v1.md`. SKILL.md's detector
  paragraph now names `dangerous-call` as the second real
  detector (both copies, still 150 lines, `cmp` passes); the
  open decisions (which further detectors, auto-run, async)
  are unchanged.

### Third real detector: insecure-crypto over local text (round 88, 2026-11-27)

- Windows run verdict for the round-87 commit `e2d164b`
  could NOT be checked this round: the unauthenticated GitHub
  API returns 403 "API rate limit exceeded" for the shared
  egress IP (104.29.197.140) — no run list, no jobs, no
  verdict, and no fix was guessed from the absence. No token
  was used (none is available to this round) and no run log
  was downloaded. The check is deferred to the next round,
  when the rate-limit window may have reset; the red `933e0e7`
  run stays unexplained as before.
- F5's third real detector: `insecure-crypto`
  (`src/detection/insecure-crypto.js`, registered as the
  built-in `--detector insecure-crypto` alongside `stub`,
  `secret-scan`, and `dangerous-call`; CLI help and
  `runDetect` comment updated). It scans the `content` string
  of an operator-supplied local input record for six
  weak-cryptography call-site patterns (MD5/SHA-1 hash calls,
  ECB cipher mode, DES/3DES/RC4/ARC4 cipher instantiation,
  Node's deprecated `crypto.createCipher()` /
  `createDecipher()`, `Math.random()` / `random.random()`)
  and reports one finding per distinct call site in the
  `cryptographic failure` class (CWE-327, CWE-338 for the weak
  PRNG; DES/RC4 high, the rest medium — each medium pattern is
  only exploitable in a sensitive context the detector cannot
  prove), confidence `potential`, never executing the code it
  scans. No network, no scanner, no target; the detector only
  ever sees text the operator hands it. Safety properties, all
  tested: a finding carries only the matched call text (never
  the whole source line, which could hold adjacent sensitive
  data); `finding_id` is deterministic (`insecure-crypto-` +
  SHA-256 of pattern + line + column + match, first 16 hex);
  one finding per call site with the first occurrence line and
  column; at most 100 findings per record with the truncation
  recorded in `errors`, never silent; content over 1,000,000
  characters is skipped; a record without usable content is
  counted in `skipped`, never thrown; batch records follow the
  stub convention (batch `tool` forced as `discovery_tool`).
  A DES cipher in ECB mode is two distinct weaknesses and
  yields two findings, one per pattern (tested explicitly).
  The detect → validate → dedupe → report pipeline is proven
  end to end by test (findings validate as `valid` under the
  generic checklist — `cryptographic failure` has no dedicated
  checklist class and resolves to the generic fallback, the
  same situation as round 87's code-injection classes — and
  the JSON report carries the per-finding evidence checklist).
  16 new tests (`tests/insecure-crypto.test.js`); see
  `docs/detection-insecure-crypto-v1.md`. SKILL.md's detector
  paragraph now names `insecure-crypto` as the third real
  detector (both copies, still 150 lines, `cmp` passes); the
  open decisions (which further detectors, auto-run, async)
  are unchanged.

### Fourth real detector: hardcoded-credential over local text (round 89, 2026-11-28)

- Windows run verdicts, checked first this round (the
  round-88 API rate limit had reset): run 46034607189 for the
  round-87 commit `e2d164b` completed 2026-11-27T16:33:24Z
  with conclusion `success` — job `test` success, every step
  success including `Run npm test`. This is the fourth green
  Windows run in the project's history and the first green
  run for the round-87 commit itself, so the round-87
  detector change causes no Windows regression. The
  round-88 commit `98f09cb` is RED: run 46039065088 completed
  2026-11-27T17:07:30Z with conclusion `failure` — job `test`
  failed at step `Run npm test` (setup, checkout, setup-node
  all success). The failing test name is not retrievable
  from the lab without repo-admin log access (log download
  returns 403), so no fix was attempted — a blind fix is not
  a fix. A bounded local investigation found no
  Windows-hostile construct in the round-88 change (no
  `os.EOL` / `path.sep` / `process.platform` use in the new
  detector or its tests; the win32 simulation passes
  833/0/16; the new CLI test follows the same temp-dir
  pattern as the round-87 CLI test, which passed on Windows
  in run 46034607189) — so the red run stays unexplained,
  not resolved: it may be a flake in a timing-sensitive
  pre-existing test or a genuine Windows-only issue
  invisible without the log. The red `933e0e7` run is now
  joined by a second unexplained red run on the same suite.
- F5's fourth real detector: `hardcoded-credential`
  (`src/detection/hardcoded-credential.js`, registered as the
  built-in `--detector hardcoded-credential` alongside `stub`,
  `secret-scan`, `dangerous-call`, and `insecure-crypto`; CLI
  help and `runDetect` comment updated). It scans the
  `content` string of an operator-supplied local input record
  for credential-named variables assigned a quoted string
  literal (password / passwd / pwd, API key names,
  secret/token names — `=`, `:=`, or `:` operators) and
  reports one finding per distinct assignment site in one
  class — use of hard-coded credentials (CWE-798, high) —
  confidence `potential`, never executing the code it scans.
  No network, no scanner, no target; the detector only ever
  sees text the operator hands it. Safety properties, all
  tested: a finding NEVER carries the literal value — the
  matched assignment is rebuilt as `<name><operator> "****"`
  (fixed four asterisks, no length information) before any
  finding is built, so no layer can leak it, and the
  finding_id hashes the masked match, not the secret;
  `finding_id` is deterministic
  (`hardcoded-credential-` + SHA-256 of pattern + line +
  column + masked match, first 16 hex); one finding per
  assignment site; at most 100 findings per record with the
  truncation recorded in `errors`, never silent; content
  over 1,000,000 characters is skipped; a record without
  usable content is counted in `skipped`, never thrown;
  batch records follow the stub convention (batch `tool`
  forced as `discovery_tool`). The detect → validate →
  dedupe → report pipeline is proven end to end by test
  (findings validate as `valid` under the generic checklist
  — the class has no dedicated checklist — and the JSON and
  Markdown reports were both tested to contain no assigned
  literal). 15 new tests
  (`tests/hardcoded-credential.test.js`); see
  `docs/detection-hardcoded-credential-v1.md`. SKILL.md's
  detector paragraph now names `hardcoded-credential` as the
  fourth real detector (both copies, still 150 lines, `cmp`
  passes); the open decisions (which further detectors,
  auto-run, async) are unchanged.

### First real detector: secret-scan over local text (round 86, 2026-11-27)

- Windows run verdict for the round-85 commit `82d68d4`
  (round 86, part 1): run 45884755893 completed
  2026-11-26T19:36:10Z with conclusion `success` — job `test`
  success, every step success including `Run npm test`. This is
  the second green Windows run in the project's history (after
  run 45881977604 for `d2d1991`) and the first green run for
  the round-85 commit itself, so the round-85 ENOENT change
  causes no Windows regression. The red `933e0e7` run is now
  sandwiched between two green runs on the same suite, which
  strengthens the flake hypothesis — but the failing test name
  is still unknown (log download 403), so the red run stays
  unexplained, not resolved, and no fix was attempted. A green
  run proves no regression, not that the new ENOENT branches
  fired: they only fire on Windows when a state path goes
  through a file, which the suite does not exercise.
- F5's first real detector: `secret-scan`
  (`src/detection/secret-scan.js`, registered as the built-in
  `--detector secret-scan` alongside `stub`; CLI help and
  `runDetect` comment updated). It scans the `content` string
  of an operator-supplied local input record for five strict
  fixed-format credential patterns (AWS access key ID, GitHub
  classic and fine-grained tokens, Slack tokens, private-key
  PEM headers) and reports one finding per distinct secret in
  the `information disclosure` class (`severity: high`,
  `cwe_id: CWE-200`, confidence `potential` — it never checks
  whether a credential is live, because it never contacts any
  service). No network, no scanner, no target; the detector
  only ever sees text the operator hands it. Safety properties,
  all tested: a finding never contains the full matched secret
  (proof of concept and evidence carry first 4 + `****` +
  last 4; the PEM header is not secret material and is carried
  verbatim); `finding_id` is deterministic
  (`secret-scan-` + SHA-256 of pattern + value, first 16 hex);
  one finding per distinct (pattern, value) with the first
  occurrence line; at most 100 findings per record with the
  truncation recorded in `errors`, never silent; content over
  1,000,000 characters is skipped; a record without usable
  content is counted in `skipped`, never thrown; batch records
  follow the stub convention (batch `tool` forced as
  `discovery_tool`). The detect → validate → dedupe → report
  pipeline is proven end to end by test (findings validate as
  `needs_evidence` — the checklist also requires a
  `response_log` — and the JSON report carries the
  `information disclosure` evidence checklist). 16 new tests
  (`tests/secret-scan.test.js`); see
  `docs/detection-secret-scan-v1.md`. SKILL.md's detector
  paragraph now names `secret-scan` as the first real detector
  (both copies, still 150 lines, `cmp` passes); the open
  decisions (which further detectors, auto-run, async) are
  unchanged.
- Phase movement: F5 ~20% → ~35% (the interface plus the
  first working detector, CLI wiring, docs, and tests; more
  detectors and the auto-run/async decisions remain). All
  other phases unchanged.

### ENOENT-through-a-file: same taxonomy for every state reader (round 85, 2026-11-27)

- Round 83 fixed the ENOENT-through-a-file case at one call site
  (token-digest read). This round applies the same fix everywhere
  a state read treats ENOENT as "missing": on Windows a path
  through a file is reported as ENOENT, not ENOTDIR, so a
  broken path was previously misread as "no state yet". New
  module `src/policy/storage-errors.js` (round 85) now holds
  `classifyStateReadError()` (token-digest + kill-switch reads),
  `classifyTokenFileError()` (rotate/revoke-token), and the
  shared probe `hasNonDirectoryAncestor()` — walk ancestors
  with `lstat`; a file ancestor means the path is invalid, a
  missing ancestor is ignored, `EACCES`/`EPERM`/`ELOOP` abort
  the walk and return `false` (fail-closed: keep the original
  error). The probe is a property of the path, not of the
  error: the same ENOENT can mean "genuinely missing" on one
  machine and "invalid path" on another.
- Wired to every reader that assumed ENOENT means missing:
  `PersistentKillSwitch` (load + snapshotLockless),
  `collectAudit` (operator status), `auditStatePermissions`
  (throws `STATE_PERMISSION_PATH_INVALID`), the install
  verifier (CLI entrypoint, kill-switch, audit log, scope
  config checks — a file parent now fails the check instead
  of passing it as "nothing there yet"), `state-backup`
  (`BACKUP_STATE_INVALID` / `BACKUP_CORRUPT`) and
  `state-export` (`STATE_EXPORT_STATE_INVALID` instead of
  silently returning the empty default state), and the CLI
  itself (`bin/sentinel.js`): `auditHealthWithStateReserve`
  now reports `KILL_SWITCH_STATE_PATH_INVALID` instead of
  falling through as "no state file yet", and the
  token-rotation lock / metadata / removal paths report
  `RESET_TOKEN_ROTATION_PATH_INVALID`. Existing codes are
  reused; no new error code was invented. `verify-install`
  still passes 7/7.
- One regression test added (`tests/storage-errors.test.js`):
  synthetic Windows-style ENOENTs plus `ENOENT` with a real
  file ancestor. The new ENOENT branches are only reachable
  on Windows through real filesystem calls (on Linux a path
  through a file yields ENOTDIR, which the existing branches
  already map), so the Linux suite proves they do not change
  genuinely-missing behavior, not that they fire — the
  Windows run is the proof for that, same as round 83.
  Linux suite: 802 tests (801 + 1), 798 pass, 0 fail, 4
  skipped (win32-only); win32 simulation 786 pass, 0 fail,
  16 skipped. The audit-log EACCES probe test now also copies
  `storage-errors.js` into its scratch skill tree.
- Windows run verdict for the round-84 commit `933e0e7`
  (round 85, part 1): run 45882467549 completed
  2026-11-26T23:31:34Z with conclusion `failure` — job `test`
  failed, step `Run npm test` exit 1 after ~48 s. The failing
  test name is not visible through the API (log download 403),
  so no fix was attempted and none was guessed; the local
  suite is green 3x on the same commit, so this is either a
  Windows-only failure or a flake. The second consecutive
  green run was NOT recorded — there is no second green run.
  The evidence needed is the failing test name from the run
  log (user's admin access, when awake). No phase movement:
  audit found no other decision-free lab-local polish gap
  (see the round-85 capability report for the full audit).

### First green Windows run: the round-83 fixes are confirmed (round 84, 2026-11-27)

- The first `windows-test` run after round 83 (run 45881977604,
  head `d2d1991`, 2026-11-26T19:13:08Z) completed with
  conclusion `success` — job `test` success, every step success
  including `Run npm test` (~39 s). This is the first green
  Windows run in the project's history; the workflow had failed
  on every run since round 28 (53/53 before round 81, then the
  runs for `bcc3037` and `0897b2e`).
- The ten run-54 fixes from round 83 are therefore confirmed on
  a real Windows runner, not just by local simulation: (1)
  `redact()` no longer runs `new URL()` on Windows paths;
  (2) drill polite-cancel via IPC `cancel` on win32; (3)
  digest-read ENOENT walks ancestors and reports
  `RESET_TOKEN_FILE_PATH_INVALID` when a parent is a file;
  (4) the pending-promise scanner normalizes paths to
  forward slashes; (5) `checkTool` has a default command
  runner, so `sentinel status` now reports the real tool
  count. The `tests/windows-platform.test.js` win32-only
  tests, skipped on POSIX, are verified by this run itself.
- Safe status changes with this run: the "implemented but not
  proven to pass on Windows" caveat from rounds 81–83 is
  retired for these fixes. It is not a phase move — no new
  capability was built and no blocked decision was taken in
  this round (docs-only, +2 files). The remaining blockers
  are unchanged: `asset_url` scrub, F5 real detectors, F6
  policies, release tagging, and the local-lab rule.
- Linux suite stays green alongside: 801 tests, 797 pass,
  0 fail, 4 skipped (win32-only), `verify-install` 7/7.

### Fix the 10 Windows run-54 failures by name (round 83, 2026-11-27)

- The user uploaded the run-54 log archive, so all ten failing test
  names are known for the first time. Each is a genuine
  Windows-vs-Linux difference, none of them the POSIX mode bits
  round 81 fixed: (1) audit-log `redact()` ran `new URL()` on every
  string, and a Windows path `C:\...` parses as URL scheme `c`,
  whose `toString()` lowercases the drive letter — URL parsing is
  now gated on `scheme://`, credentials in real URLs are still
  stripped; (2-5) the drill's polite cancel was SIGTERM, which
  Windows cannot deliver to a handler (TerminateProcess kills
  outright), so the stubborn worker died on the polite step and the
  escalation check failed — the polite step is now an IPC `cancel`
  message on win32, SIGTERM unchanged on POSIX, SIGKILL escalation
  unchanged on both; (6-7) a path through a file yields ENOENT on
  Windows, not ENOTDIR, so rotate/revoke degraded to
  "unauthorized" — an ENOENT digest read now walks the ancestors
  and reports `RESET_TOKEN_FILE_PATH_INVALID` when a parent is a
  file; (8-9) the pending-promise scanner compared
  `path.relative` output (backslashes on Windows) against the
  forward-slash allowlist — relative paths are now normalized to
  forward slashes; (10) `sentinel status` always reported 0 tools
  available because `probeTools` called `checkTool` with no command
  runner and `checkTool` had no default — the runner now defaults
  to the real one (masked on Linux, where no documented tools are
  installed; exposed on Windows, where docker is installed).
- Linux mode assertions stay strict (0600/0700); no new platform
  skip was added. Safe status until a Windows run passes: the fix
  is implemented but not proven to pass on Windows.

### Windows run 54 verdict: round-81 fix not proven green (round 82, 2026-11-27)

- The first `windows-test` run after round 81 (run 54, head
  `bcc3037`, 2026-11-26T18:38:39Z) completed with conclusion
  `failure` — the `Run npm test` step failed with exit code 1
  after a near-full-duration run, the same shape as the 53
  runs before it. The POSIX-mode diagnosis from round 81
  therefore did not turn the run green. Safe status until a
  Windows run passes: the fix is implemented but not proven
  to pass on Windows.
- The failing test name is still not visible from the lab:
  the jobs API names only the failed step (`Run npm test`),
  and the check-run carries no output and a single
  annotation ("Process completed with exit code 1"). The run
  log download still needs admin access, and no fix was
  guessed from the verdict alone — per the user's rule for
  this round, an unreadable failing test name means stop,
  not speculate.
- Checked locally and cleared as a cause of the branching
  logic: a one-off platform simulation (a `--require`
  preload that reports `process.platform === 'win32'` so
  the suite's win32 branches and skips engage) ran the
  full suite green — 780 pass, 0 fail, 16 skipped. That is
  NOT proof the real Windows run passes: the simulation
  cannot reproduce OS-level Windows behavior (real `chmod`
  no-ops, real `0666`/`0777` mode bits, real path
  separators in the OS, real symlink privileges), so it
  only proves the branching logic, not the run.
- No code changed in this round and no test was loosened:
  the Linux `0600`/`0700` assertions stay strict, and no
  new platform skip or exception was added. What changed
  is the record only: this entry and a status paragraph
  in `docs/state-permissions-v1.md`. The next step is
  named, not taken: the failing test name is readable
  only from the Windows run log, which needs the user's
  admin access.

### Windows CI failure investigated and fixed (round 81, 2026-11-27)

- The `windows-test` workflow failed on all 53 runs since round
  28, always in the `npm test` step. The cause: the suite
  asserted POSIX permission bits (`stat().mode & 0o777 ===
  0o600` for files, `0o700` for directories) in ~20 places,
  and the whole round-45 permission layer encodes them
  end to end. On Windows those bits do not exist — Node
  reports every file as `0666` and every directory as `0777`,
  and `fs.chmod` is a no-op except for the read-only bit —
  so the assertions could never pass there. No other certain
  cause was found: POSIX shell commands, `mount`/`umount`,
  and the nobody probes were already skipped or
  platform-aware on `win32`, and no test concatenates paths
  with `'/'`.
- `src/policy/state-permissions.js` now knows the platform
  boundary in one place: `posixModesApply()` (`platform !==
  'win32'`). The audit skips mode checks on Windows
  (`posixModes: false` in the result) but still refuses
  symlinks and special files; repair therefore never reports
  a tightening it did not perform; `verify-install` passes
  the state-permissions check for a normal Windows state
  directory (its PASS message says POSIX modes do not apply
  there). The privacy guarantee on Windows is the OS ACL,
  which Node cannot observe — documented in
  `docs/state-permissions-v1.md`, not hidden.
- Tests assert modes through the new
  `tests/helpers/private-mode.js` (exact bits on POSIX;
  existence + entry kind on Windows). The mode-behavior
  tests in `tests/state-permissions.test.js` are skipped on
  Windows; `tests/windows-platform.test.js` pins the Windows
  behavior (skipped on POSIX — verified by the Windows CI
  run itself). Symlink-creation sites in four test files now
  skip instead of failing when the platform refuses to create
  a symlink (the `backup-restore.test.js` precedent). A new
  `.gitattributes` pins LF endings on checkout (defense
  against CRLF; the docs tests trim lines, so this is
  hardening, not a proven cause). SKILL.md gains one
  sentence noting the Windows exception to the permission
  standard.
- Honest limit: the exact failing test names on Windows were
  never readable from the lab (log download needs admin
  access), and there is no local Windows machine — the fix
  rests on documented Node behavior plus the 53/53 failure
  record, not on a reproduced Windows run. If the Windows
  run still fails after this round, the log will name the
  next cause.

### Report generated_at fallback unified (round 80, 2026-11-26)

- `generateReport`'s own `generated_at` fallback (newest finding
  `created_at` when `options.generatedAt` is absent) now calls
  the shared `pickGeneratedAt` helper with an empty reports
  array (`pickGeneratedAt([], findings)`) instead of its own
  lexical `.sort()` over `created_at`. The round-73 claim that
  the two orderings were "equivalent for valid ISO strings"
  was wrong on probe: a lexical sort and a `Date.parse` sort
  disagree on mixed timezone offsets (`2026-01-01T23:00:00-02:00`
  is 2026-01-02T01:00:00Z but sorts lexically before
  `2026-01-02T00:30:00Z`), non-padded dates (`2026-1-1`
  sorts lexically after `2026-01-02T00:00:00Z`), and two
  representations of the same instant (lexical order picks by
  string shape; `Date.parse` ties sort stably, so input order
  wins). `validateFinding` never checks `created_at`'s format
  (it is not a required field), so such values genuinely
  reach the fallback. The new behavior is the chronological
  one in all three cases; for same-format ISO inputs the
  output is byte-identical (sha256 goldens pinned on the
  pre-refactor code). This closes the last polish item from
  round 73's F5; the only remaining open item from the
  report rounds is the `asset_url` scrub decision, which
  needs the user.

### Report stats error findings (round 79, 2026-11-26)

- `sentinel report stats` now excludes findings with verdict
  `error` from every breakdown: their declared severity,
  CVSS score, class, and asset are not trusted, so they
  contribute to no severity bucket, no CVSS distribution, no
  class count, and no top-asset count. They are still counted
  in `total` and in the verdict counts, and are named by a new
  `error_findings` line in text (`Error findings: N (not
  counted in severity, CVSS, class, or top assets)`) and key
  in `--json` — present only when greater than zero, so
  generator-produced output stays byte-identical. Interaction
  with round 77's `invalid_severity`: the two are independent,
  not a partition — `invalid_severity` counts
  invalid/missing-severity findings regardless of verdict,
  `error_findings` counts verdict-`error` findings regardless
  of severity validity; every invalid-severity finding is
  `error`, so `invalid_severity` is always a subset of
  `error_findings`. The severity buckets sum to `total` minus
  `error_findings`. This closes the last breakdown-pollution
  item from round 74's F5. One consequence: the `unknown`
  class is unreachable through stats (any finding that would
  map to it is an `error` finding); `classOf` still returns
  `unknown` for direct callers. The summary line is unchanged
  (the generator's wording counts declared valid severity,
  error findings included) — on a hand-edited file it can name
  more criticals than the Severity line shows, and the Error
  findings line explains why. Two pre-existing tests were
  updated for the deliberate behavior change (the
  band-mismatch test, which used to pin the declared severity
  being counted, and the blank-type/missing-asset test, whose
  fixtures are `error` findings); generator-produced goldens
  (FIVE, empty, FIVE+FP, md/json) are unchanged.

### Report stats class resolution (round 78, 2026-11-26)

- `sentinel report stats` now resolves each finding's class
  through the validator's evidence-class resolution
  (`resolveEvidenceClass` over
  `knowledge/evidence-checklists.json`, 15 classes): aliases
  and prefixed spellings of one class merge into its
  canonical id — `SQLi` and `Blind SQL Injection` count as
  `sql injection`, `auth bypass via JWT` counts as
  `authentication bypass` by file-order precedence — while a
  spelling no class matches falls back to the normalized raw
  string and a missing or blank type still counts as
  `unknown`. The resolution needs no evidence (it matches the
  type string alone). This closes the raw-string limitation
  from round 74's F5. No existing golden moved
  (generator-produced fixtures spell their classes in full,
  which already equals the canonical id); the generator's
  md/json goldens are unchanged. One documented gap: the
  matcher does not normalize hyphens, so `sql-injection`
  matches neither `sql injection` nor `sqli` and stays its
  own class.

