# Brave small-repo audit, ninth set — r394 (2026-12-23)

Operator batch r394–r396. Same HackerOne scope as r385–r393
(non-fork, non-deprecated/archived repos under github.com/brave
and brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email, or
submit. The twenty-four r385–r393 repos were not repeated.

## Repos chosen

- `brave/brave-search-cursor-plugin` @ `4d340c3` (2026-10-15) —
  Cursor plugin for Brave Search (1 file / 351 lines swept;
  install.sh and commands/skills reviewed manually).
- `brave/playlist-component` @ `6bd1c0a` (2026-05-29) — iOS
  playlist media detector (JavaScript, 4 files / 419 lines).
- `brave-intl/challenge-bypass-ristretto-wasm` @ `ee05872`
  (2025-12-09) — WASM bindings for challenge-bypass tokens
  (Rust, 3 files / 300 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata excluded):
**216 invocations, 14 findings, all false positives** on
triage — cursor-plugin 7 (path-traversal hits in the local
template validator, one prototype-pollution keyword hit);
playlist-component 2 (fetch of a `blob:` URL, fixed object
spread); cbr-wasm 5 rust-unwrap-expect (see observation).

Manual review of the valuable paths, tested-negative:

- Plugin install.sh copies an allowlist of files, refuses to
  overwrite a directory that is not its own copy, and strips
  nested `.env*` files from the copy (`install.sh:20,33-74`).
- Playlist detection only accepts https / blob-https media
  URLs (`index.js:41-85`).

Below-gate observations (2): (1) cbr-wasm
`create_from_encoded` / `verify_and_unblind_from_encoded`
`.unwrap()` base64 decoding of their string inputs
(`cbr-wasm/src/lib.rs:152-182`), so malformed input panics the
WASM instance instead of returning the Result error the macro
decode path returns — instance self-DoS, attacker-reachable
deployment not provable from source, fails the r237
reachable-sequence gate today. (2) The `/bx-install` command
instructs `curl ... | sh` from the brave-search-cli repo
(`commands/bx-install.md:39`, with warnings and a
download-first alternative) — a user-consented install path,
not an attacker path. Public duplicate check: disclosed
advisories are browser/Chromium CVEs, none matching these
repos' current source; private duplicate status remains
unknowable.

## Denominator

8 groups: 5 tested-negative (cursor-plugin install/validator/
command source; playlist-component detector source; cbr-wasm
token source; detector sweep across all three repos; public
duplicate check), 3 unreachable (live deployments incl. WASM/
plugin consumers — no live hunting this round; brave-core/
browser surface — out of this round's small-repo scope;
private duplicate status). 0 candidates above the gate, 2
below-gate observations. Honestly empty for the three repos
audited at source level (27 Brave small repos audited across
r385–r394); the Brave program as a whole is not honestly
empty, so no checkmark. No draft, email, or submit.
