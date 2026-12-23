# Brave small-repo audit — r404 (2026-12-23)

Batch r403–r405. Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email,
submit, commit, or push.

## Repos chosen

- `brave-intl/bat-native-bip39wally-core` @ `4bf646b` —
  libwally-core fork for BIP39/BIP32 wallet primitives
  (C/C++/Python/JS, 108 files / 30,280 lines swept; vendored
  secp256k1/ccan/ctaes/scrypt/cpufeatures subtrees excluded).
- `brave/sta-rs` @ `de63dae` — STAR/PPOPRF/Shamir secret
  sharing (Rust, 27 files / 4,534 lines).
- `brave/pull-merge` @ `3ffa019` — GitHub Action adding LLM
  review to pull requests (JavaScript, 47 files / 4,859 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata and the vendored
crypto subtrees above excluded; extensions widened with
`.sh/.c/.h/.cc/.cpp/.java`): **4,914 invocations, 165
findings, all false positives** on triage — bip39wally 9
(dangerous-call in setup.py/tests, http in comments/tests);
sta-rs 109 (65 unwrap-expect mostly benches/examples, 34
dangerous-call on PPOPRF cryptographic `eval`, 9
unchecked-arithmetic); pull-merge 47 (30 prototype-pollution
keyword hits on fixed assignments/tests, 6 dangerous-call,
4 fetches of GitHub patches, 2 hardcoded-credential in tests).

Manual review of the valuable paths, tested-negative:

- pull-merge reads `.github/pull-merge.json` with no ref, i.e.
  the maintainer-controlled default branch, not PR head
  (`src/getConfig.js`); filterdiff is spawned without a shell
  (`src/filterdiff.js:14`); Dependabot/Renovate patch paths
  run only for those bot actors and fetch github.com compare
  diffs.
- sta-rs uses `SysRng`; no `unsafe` in non-test source; the
  README states the libraries are unaudited research code.
- bip39wally own code has no strcpy/strcat/sprintf/gets;
  memcpy uses are fixed-size.

Below-gate observations (2): (1) pull-merge `execSync`
templates interpolate owner/repo and commit SHAs
(`src/getPatch.js:68,81`) only in the clone fallback after an
API failure, with values from event context, workflow inputs,
or default-branch config — trusted sources, not a fork PR
author. (2) pull-merge debug mode logs options/inputs
including API keys (`action.cjs:92-97`) — operator-enabled
only, and GitHub masks secret values in logs. Public
duplicate check: no disclosed advisory matches these repos'
current source; private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (bip39wally own-code source;
sta-rs source; pull-merge action source; detector sweep
across all three repos; public duplicate check), 3
unreachable (live services/deployments incl. consumer
pull-merge workflows — no live hunting this round;
brave-core/browser surface — out of this round's small-repo
scope; private duplicate status). Not checked: the vendored
bip39wally subtrees listed above. 0 candidates above the
r237 gate, 2 below-gate observations. Honestly empty for
the three repos audited at source level; the Brave program
as a whole is not honestly empty, so no checkmark. No draft,
email, or submit.
