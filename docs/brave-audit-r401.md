# Brave small-repo audit — r401 (2026-12-23)

Batch r400–r402. Same HackerOne scope as r385–r393
(non-fork, non-deprecated/archived repos under github.com/brave
and brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email,
submit, scanner, commit, or push.

## Repos chosen

- `brave/constellation` @ `505cf8d` (2026-12-04) — nested
  STAR threshold-aggregation library (Rust, 6 files / 2,297
  lines swept).
- `brave/near-verifier` @ `be3e1c9` (2026-12-15) — TEE
  attestation verifier for the NEAR AI Cloud backend behind
  Brave Leo (Python, 42 files / 11,533 lines).
- `brave/ocelot` @ `121ac89` (2026-11-13) — webpage-data
  collection, training, and evaluation toolkit for the Ocelot
  summarisation model (Python, 60 files / 6,870 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata excluded):
**2,916 invocations, 87 findings, all false positives** on
triage — constellation 45 (12 dangerous-call hits are the
protocol `.eval(` method, 30 unwrap mostly api.rs tests, 3
unchecked-arithmetic index hits); near-verifier 35 (32
dangerous-call subprocess list-argv calls without shell; the
git clone validates the GitHub URL regex and full commit SHA
first, `verifier/verifications/image.py:140-145`; 3
hardcoded-credential dummy values in tests); ocelot 7 (local
subprocess dangerous-call hits, 1 insecure-transport on the
`http://host:port/v1` docstring, 1 dummy test credential).

Manual review of the valuable paths, tested-negative:

- near-verifier subprocess calls are list-argv with timeouts;
  repo URL and SHA are validated before cloning.
- ocelot clients default to local `http://127.0.0.1:8000`.
- constellation has no detected unsafe/transmute surface.

Below-gate observations (2): (1) constellation
`String::from_utf8(...).unwrap()` on a recovered measurement
(`src/format.rs:134`) — a potential panic if a non-UTF8
measurement passes the threshold, but this is a library with
an explicit not-audited disclaimer and no deployment
reachable sequence is provable from source. (2) The ocelot
data API is an unauthenticated FastAPI app
(`src/data/api/main.py`) and its compose file publishes
`8000:8000` while forwarding to LLM backends with operator
keys — a local training tool; deployment reachability is not
provable. Public duplicate check: "Ocelot" advisory hits are
the ThreeMammals .NET gateway and an accelerator toolkit, not
brave/ocelot; no advisory matches these three repos; private
duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (constellation aggregation
source; near-verifier subprocess/validation source; ocelot
data/training source; detector sweep across all three repos;
public duplicate check), 3 unreachable (live
services/deployments incl. the ocelot API and NEAR backend —
no live hunting this round; brave-core/browser surface — out
of this round's small-repo scope; private duplicate status).
0 candidates above the r237 gate, 2 below-gate observations.
Honestly empty for the three repos audited at source level;
the Brave program as a whole is not honestly empty, so no
checkmark. No draft, email, submit, commit, or push.
