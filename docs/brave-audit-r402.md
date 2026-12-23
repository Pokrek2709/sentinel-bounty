# Brave small-repo audit — r402 (2026-12-23)

Batch r400–r402. Same HackerOne scope as r385–r393
(non-fork, non-deprecated/archived repos under github.com/brave
and brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email,
submit, scanner, commit, or push.

## Repos chosen

- `brave/kuchikiki` @ `8e8a38f` (2025-11-15) — HTML
  tree-manipulation library, Kuchiki fork (Rust, 12 files /
  2,394 lines swept).
- `brave/wallet-standard-brave` @ `1aa156a` (2026-12-14) —
  Solana wallet-standard adapter for Brave Wallet
  (TypeScript, 10 files / 558 lines).
- `brave/blade` @ `1e6c793` (2025-07-23) — BLaDE mobile
  performance/battery evaluation platform (Python, 30 files /
  4,493 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata excluded):
**1,404 invocations, 92 findings, all false positives** on
triage — kuchikiki 23 (17 unwrap in parser/iter/tree and
examples, 6 unsafe-block in Cell/NodeDataRef helpers);
wallet-standard-brave 2 (prototype-pollution keyword hits on
`#listeners[event]` typed as `EventsNames`,
`src/wallet.ts:121,131`); blade 67 (40 dangerous-call and 25
tainted-py-command-execution on adb os.system/os.popen calls,
1 insecure-transport on an HID reference URL in a comment, 1
insecure-crypto random in a pageload tool).

Manual review of the valuable paths, tested-negative:

- kuchikiki `NodeDataRef` keeps the owning `NodeRef` alive
  beside the raw pointer (`src/node_data_ref.rs:60-82`); the
  cell_extras unsafe invariants are documented.
- wallet-standard-brave delegates connect/sign to the Brave
  Wallet provider; listener keys come from a fixed type union.
- blade adb commands are built from the lab operator's own
  device configuration.

Below-gate observations (2): (1) blade interpolates
`adb_identifier`/`ip`/`port` configuration values into
`os.system` strings (`src/tools/libs/adblib.py:36,48,58,78`)
— the operator's own lab configuration, not attacker input.
(2) kuchikiki's unsafe surface rests on internal
Cell/keep-alive invariants; no attacker reachable sequence is
provable from source. Public duplicate check: disclosed
advisories are browser/Chromium CVEs and brave-core wallet
provider issues, none matching these repos' current source;
private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (kuchikiki tree/unsafe source;
wallet-standard adapter source; blade adb/tooling source;
detector sweep across all three repos; public duplicate
check), 3 unreachable (live lab devices and the brave-core
wallet provider; brave-core/browser surface — out of this
round's small-repo scope; private duplicate status).
0 candidates above the r237 gate, 2 below-gate observations.
Honestly empty for the three repos audited at source level;
the Brave program as a whole is not honestly empty, so no
checkmark. No draft, email, submit, commit, or push.
