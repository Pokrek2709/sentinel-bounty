# Brave small-repo audit — r400 (2026-12-23)

Batch r400–r402. Same HackerOne scope as r385–r393
(non-fork, non-deprecated/archived repos under github.com/brave
and brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email,
submit, scanner, commit, or push.

## Repos chosen

- `brave/psst-component` @ `ce75010` (2026-12-16) — isolated-
  world injected scripts for the Privacy Settings Tuning Tool
  (TypeScript, 27 files / 4,693 lines swept).
- `brave/transparency-report-generator` @ `cf8ce2a`
  (2026-12-05) — transparency-report data generator
  (TypeScript, 9 files / 1,087 lines).
- `brave/poprf-ristretto` @ `d00927a` (2026-12-02) — POPRF
  (RFC 9497) over ristretto255-SHA512 with FFI/JS/WASM
  (Rust/TS, 25 files / 5,360 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata excluded):
**1,647 invocations, 113 findings, all false positives** on
triage — psst-component 13 (dangerous-call and
prototype-pollution hits in tests/webpack, one
hardcoded-credential on the example `accessToken` in a comment
at `src/chatgpt/user.ts:435`, webpack `readdirSync`
path-traversal); transparency-report-generator 13
(npm-unsafe/tainted-ssrf on fetches to fixed hosts
api.coinbase.com, api.coingecko.com, api.gemini.com,
api.uphold.com, ads-serve.brave.com; credentials from env);
poprf-ristretto 87 (55 rust-unsafe-block in the documented
C-ABI FFI, 28 unwrap mostly benches/examples/doc-example, 2
unchecked-arithmetic on `bytes[2*i+1]` at
`poprf-ristretto/src/serde_util.rs:108` guarded by the
`bytes.len() != N*2` length check).

Manual review of the valuable paths, tested-negative:

- psst `src/` has no eval/innerHTML/postMessage/
  document.write; selectors use `CSS.escape`.
- transparency endpoints are fixed HTTPS; secrets come from
  environment variables.
- poprf FFI helpers tolerate `(NULL, 0)`, destroy functions
  are NULL-safe, lib unwraps are doc-examples and
  constant-parameter invariants.

Below-gate observations (2): (1) transparency fetches the
operator-supplied `BRAVE_MAUDAU_URL` env value as-is
(`src/modules/brave.ts:99-104`) and uses the public Ethplorer
`freekey` (`src/modules/brave.ts:126`) — the operator's own
configuration, not an attacker path. (2) The poprf FFI unsafe
surface rests on the C caller contract; pointer misuse is
documented UB, not an attacker reachable sequence provable
from source. Public duplicate check: disclosed advisories are
browser/upstream CVEs, none matching these repos' current
source; private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (psst injected-script source;
transparency fetch/credential source; poprf core/FFI source;
detector sweep across all three repos; public duplicate
check), 3 unreachable (live services/deployments — no live
hunting this round; brave-core/browser surface — out of this
round's small-repo scope; private duplicate status).
0 candidates above the r237 gate, 2 below-gate observations.
Honestly empty for the three repos audited at source level;
the Brave program as a whole is not honestly empty, so no
checkmark. No draft, email, submit, commit, or push.
