# Emergency-stop freeze wiring (round 324, 18 Dec 2026)

Round 5 of the r320–r326 gap-closing sequence ("Tutup semua
celah dalam beberapa ronde ke depan", 18 Dec 2026 10:22 WIB;
"Tetap lanjut" 11:01 WIB). Local lab only; no live hunting,
submit, email, X post, or transaction.

## The gap

r313 built the emergency stop (`createEmergencyStop` in
`src/policy/credential-isolation.js`) but it was in-memory
only and bound only callers that checked it. Its own doc
named the limit: "`assertToolCallAllowed` only freezes
callers that check it; wiring it into every tool-call path is
future work." A freeze that dies with the process and that
no CLI route consults is a flag, not a stop.

## What is wired now

Persistent state: `<state-dir>/emergency-stop.json`
(`src/policy/emergency-freeze.js`), mode 0600, atomic
tmp+rename write, append-only hash-chained freeze/unfreeze
audit inside the file. Semantics keep r313: freeze blocks
tool calls, no exception overrides it, unfreeze requires a
different actor than the freezer plus a stated reason,
sessions named at freeze time are revoked in the real
operator-session store and stay revoked after unfreeze.
A corrupt, symlinked, or hash-chain-broken state file is
fail-closed (`EMERGENCY_STOP_STATE_CORRUPT`), never silently
"not frozen". Operator surface:

```
sentinel emergency-stop status [--state-dir <path>]
sentinel emergency-stop freeze --actor <id> --reason <reason> [--revoke-session <id>]...
sentinel emergency-stop unfreeze --actor <id> --reason <reason>
```

Wired paths, enumerated from the code:

1. **Every `bin/sentinel.js` CLI route** — one choke point in
   `main()` classifies the route (`classifyCliRoute` /
   `CLI_ROUTES`, 41 routes) and refuses non-exempt routes
   before the handler runs. The refusal JSON carries
   `EMERGENCY_STOP_FROZEN`, the route, and the recorded
   freezer/reason/time, and is appended to the operator
   audit log as `EMERGENCY_STOP_REFUSAL` (`auditLogged:
   false` exits 4, the established pattern). Unknown
   commands/subcommands classify as `unknown` and fail
   closed. State-dir resolution: `--state-dir` in argv,
   else `SENTINEL_STATE_DIR`, else the canonical default —
   commands without a `--state-dir` option (`detect`,
   `report`, `report-diff`, `check-env`, `check-scope`,
   `policy`) consult the env/default, the same dir `freeze`
   writes to by default.
2. **Every standalone script** — `scripts/freeze-gate.cjs`
   is called first by all 35 tool scripts in `scripts/*.cjs`
   (analysis CLIs, measure-recall/measure-fp/bench-detect,
   fork-poc, verify-bytecode, check-deployed-versions,
   fetch-windows-logs, credential-isolation, …) and
   `scripts/freeze_gate.py` by `nim_draft.py` and
   `track_c_draft_annotate.py`. The gate fires only when the
   script is the process entry point; require()-ing a script
   as a library is the in-process boundary below.
3. **`src/http/public-fetch.js`** — `resolveFetchContext`
   refuses preview, approval minting, and fetch execution
   while frozen, module-level, so direct callers are bound
   too, before any approval token is minted or spent.
4. **`src/execution/controlled-wrapper.js`** — `execute()`
   checks the freeze before spawning and polls it during
   execution alongside the kill switch. The dep is
   injectable (`emergencyStop.assertNotFrozen`); the default
   binds the persistent freeze, so omitting the dep does not
   silently unbind it. (No production constructor exists
   today — the wrapper is library-only; this wires the path
   for when one appears.)

## Exempt while frozen (safety inspection / access removal)

`status`, `kill-switch status`, `kill-switch audit-health`,
`kill-switch trigger` (stopping more is always allowed),
`audit verify`, `session list`, `session status`,
`session revoke`, `verify-install` without `--fix`, help
text, and `emergency-stop status/freeze/unfreeze` itself —
the way out stays reachable. Everything else is refused,
including read-only tool calls (`scope list`, `target list`,
`policy`, report validate/stats via `report`): r313 froze
tool calls, not only mutations. `kill-switch reset` and
token rotate/revoke are refused while frozen — unfreeze
first, by a different actor.

Named script exemptions: `scripts/fake-win32.cjs` (test
preload, not a tool) and `scripts/pre-push-check.cjs` (the
dev verification gate; blocking it during a freeze would
also block verifying the fix that ends the incident).

## Boundaries — not wired, not claimed closed

- **Agent/host tool calls outside this skill's processes**
  (the host agent's own shell/browser/file tools) cannot be
  frozen from inside the skill. The freeze binds the
  skill's CLI, scripts, fetch, and execution wrapper only.
- **Direct `require()` of detector/analysis modules** by a
  caller that does not check the freeze (including
  require()-ing a gated script as a library). In-process
  callers are trusted code; binding them would require
  checks inside every module, which would also freeze the
  test suite's unit tests. The reachable tool-call surfaces
  (CLI, script entry points, fetch, controlled execution)
  are the wired ones.
- **Filesystem access to the state file**: a process that
  can rewrite `emergency-stop.json` can hand-edit
  `frozen: null`; the hash chain makes the edit visible
  (a freeze entry with no matching unfreeze) but cannot
  prevent it. Same trust level as the kill-switch state.
- **Already-running processes**: a detector/fetch started
  before the freeze is not retroactively stopped, except
  controlled execution, which polls. CLI invocations are
  short-lived; the next invocation is refused.
- `lab/*.js` harnesses are not entry-point gated; they are
  lab fixtures driven by tests/operators in-process, under
  the same in-process boundary.

## Validation

8 new tests (`tests/emergency-freeze-wiring-r324.test.js`):
route-table completeness against the CLI dispatch and the
per-route argv map; freeze-on refusal for every non-exempt
route with recorded reason + audit record, exempt routes
still running, same-actor unfreeze refused, different-actor
unfreeze works; freeze-off representative routes normal;
corrupt state fail-closed; session revocation persists
after unfreeze; every standalone script gated (spawned
frozen, refused) with named exemptions ungated, Python
scripts included; public-fetch preview refused/allowed;
controlled execution refused without spawning.
