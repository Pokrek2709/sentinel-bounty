# Corpus sources (round 149)

Ground-truth labelled corpus for Sentinel detectors. All fetches done
2026-12-02 via proxy `http://hatch-egress-proxy:3128` unless noted.
Only vulnerable files were copied into `corpus/` — no `.git`, no
`node_modules`, no test/lib trees. Total corpus size 142,431 bytes.

## 1. Damn Vulnerable DeFi — 8 labels, 8 files

- Repo: https://github.com/theredguild/damn-vulnerable-defi
  (old URL https://github.com/tinchoabbate/damn-vulnerable-defi 301-redirects here;
  verified with `curl -I` before cloning)
- Commit cloned (shallow, `--depth 1`): `64fddf9f96de2782f8868898d68673acb295119c`
- Fetch: `git clone --depth 1 https://github.com/theredguild/damn-vulnerable-defi.git`
- Files taken (only vulnerable contracts, not tests/libs):
  `src/unstoppable/UnstoppableVault.sol`,
  `src/naive-receiver/NaiveReceiverPool.sol`,
  `src/truster/TrusterLenderPool.sol`,
  `src/side-entrance/SideEntranceLenderPool.sol`,
  `src/selfie/SelfiePool.sol`, `src/selfie/SimpleGovernance.sol`,
  `src/climber/ClimberVault.sol`, `src/climber/ClimberTimelock.sol`
- Label source: each challenge's own prompt `src/<challenge>/README.md`
  inside the cloned repo. No function is named in those READMEs, so all
  DVD labels carry `function: null` + note, per the labelling rules.
- CWE assignments are best-match judgements from the README-described
  flaw (not from reading the contract code).

## 2. OpenZeppelin Ethernaut — 8 labels, 8 files

- Repo: https://github.com/OpenZeppelin/ethernaut (curl HEAD 200 before clone)
- Commit cloned (shallow): `d05643a40aa98c45d66247c69ffceab8f44dd8cb`
- Fetch: `git clone --depth 1 https://github.com/OpenZeppelin/ethernaut.git`
- Files taken: `contracts/src/levels/Fallback.sol`, `Fallout.sol`,
  `CoinFlip.sol`, `Delegation.sol`, `Force.sol`, `King.sol`,
  `Reentrance.sol` (note the filename: `Reentrance`, not `Reentrancy`),
  `Dex.sol`. `Dex.sol` imports OpenZeppelin libs (external, not copied);
  `Delegation.sol` is self-contained (both `Delegate` and `Delegation`
  contracts in one file).
- Label source: level descriptions
  `client/src/gamedata/en/descriptions/levels/<level>.md` inside the
  cloned repo. Those describe the goal, not the exact function, so all
  Ethernaut labels carry `function: null` + note.
- CWE-assignments: best match from the description; `ethernaut-force`
  has `cwe: null` (no precise CWE for forced balance via selfdestruct).

## 3. Uniswap C-1 — 1 label, 1 file

- Label source (read first): `~/workspace/bugbounty-defi/uniswap/SUBMISSION-C-1.txt`
  — v4-periphery, main branch; v4-core pin `59d3ecf5`; vulnerable
  function `modifyLiquiditiesWithoutUnlock`, SWEEP action, `_sweep`
  (lines 499-502), `_pay` (lines 528-537). PoC 4/4 Foundry tests.
- Code: `src/PositionManager.sol` from https://github.com/Uniswap/v4-periphery
  (curl HEAD 200), main HEAD at fetch time:
  `c6e4754dab11bd38c6f08ac51c3c868569e93d64`
- The local copy `~/workspace/bugbounty-defi/uniswap/v4-periphery/src/PositionManager.sol`
  was verified byte-identical (`diff`) to the public clone, so the public
  commit is used as provenance.
- `detector-expected: solidity-access-control` (missing authentication
  on the sweep entry point).

## 4. Relay — 4 labels, 4 files

Label sources (read first):
`~/workspace/bugbounty-defi/relay/SUBMISSION-N1.txt`,
`SUBMISSION-R-E1.txt`, `SUBMISSION-D-01.txt`, `SUBMISSION-B-01.txt`
(identical to the `.eml` copies in `~/workspace/bugbounty-defi/send/`).

### 4a. Relay settlement (R-E1, D-01, B-01) — public repo, pinned commit

- Repo: https://github.com/relayprotocol/relay-settlement (curl HEAD 200)
- Commit used: `b2f3e0e5fba9381293f030ef340ffb4872687fcf`
  (`chore: publish v0.0.7`, 2026-09-11) — fetched explicitly with
  `git fetch --depth 1 origin <commit>` because the shallow main clone
  was at a newer HEAD (`e7843b64fa1cffb22600614022f3fb5731162f62`).
- Files taken from that commit (path inside repo is
  `smart-contracts/contracts/...`):
  `contracts/RelayExecutor.sol` → `relay/r-e1/`,
  `contracts/call-resolvers/BasicCallResolver.sol` → `relay/d-01/`,
  `contracts/payload-builders/LighterVmPayloadBuilder.sol` → `relay/b-01/`.
- Each local file in `~/workspace/bugbounty-defi/relay/source/smart-contracts/contracts/...`
  was verified byte-identical (`diff`) to the file at commit `b2f3e0e`.
- Functions are named in the submit texts (`execute`, `execute`,
  `buildPayload`) and are used as `function` in the labels.

### 4b. Relay oracle N1 — public repo UNREACHABLE (see Not checked)

- Label source: `SUBMISSION-N1.txt` — relay-protocol-oracle, main @
  `55b22de6358c212c22eebb48d2df5b793a16e863` (2026-08-12),
  file `src/services/attestation/vm/solana-vm/index.ts`,
  function `getSolverPaidAmount`. PoC 2/2 jest tests.
- Corpus file `relay/n1/solana-vm-index.ts` was copied from the local
  audit-workspace copy
  `~/workspace/bugbounty-defi/relay/oracle/src/services/attestation/vm/solana-vm/index.ts`
  (contains `getSolverPaidAmount` at line 550). Its commit CANNOT be
  verified against the public repo (see Not checked below) — the label
  records this provenance warning explicitly. Function/flaw/commit in
  the label come from `SUBMISSION-N1.txt`, not from reading the file.

## 5. Rust / RustSec — 3 labels, 3 SYNTHETIC files

- Advisory DB: https://github.com/RustSec/advisory-db (curl HEAD 200)
- Commit cloned (shallow, `--filter=blob:none`):
  `9f3c50ad6a9b0dd1c74c5a15e16df52c7e29604c`
- Fetch: `git clone --depth 1 --filter=blob:none https://github.com/RustSec/advisory-db.git`
- Advisories read in full from the clone (`git show HEAD:<path>`):
  `crates/transpose/RUSTSEC-2023-0080.md` (CVE-2023-53156, integer
  overflow in `transpose::transpose`),
  `crates/http/RUSTSEC-2019-0033.md` (CVE-2019-25008, integer overflow
  in `HeaderMap::reserve`),
  `crates/mopa/RUSTSEC-2021-0095.md` (CVE-2021-45695, unsound transmute).
- The advisory DB contains advisory text only, not vulnerable crate
  source, so the three `.rs` files are SYNTHETIC minimal reproductions
  of the pattern each advisory describes. Each file header and its
  label say so (`note: SYNTHETIC ...`). Function names come from the
  advisory text. CWEs: CWE-190, CWE-190, CWE-704.
- Detectors expected (verified to exist in `src/detection/detector.js`):
  `rust-unchecked-arithmetic` (x2), `rust-transmute` (x1).

## Detector-name verification

Every non-null `detector-expected` in `labels.json` was checked against
the registry in `src/detection/detector.js` (`spec === '<name>'`):
`solidity-access-control`, `solidity-weak-randomness`,
`solidity-reentrancy`, `rust-unchecked-arithmetic`, `rust-transmute`.
Labels whose flaw has no matching detector use `detector-expected: null`
with the reason in `note`.

## Not checked

- **Relay oracle public repo** (`https://github.com/relayprotocol/relay-protocol-oracle`):
  NOT FETCHABLE on 2026-12-02 — `curl -I` → 404; `git clone` → prompts
  for credentials / auth failure; codeload tarball → 404. The repo is
  either private or deleted. N1's corpus file therefore comes from the
  local audit-workspace copy with unverifiable commit (see 4b). Do not
  treat the local copy as the public-repo source.
- **Old DVD URL** (`https://github.com/tinchoabbate/damn-vulnerable-defi`):
  301 → `https://github.com/theredguild/damn-vulnerable-defi`. Not a
  failure — followed the redirect and cloned the new location.
- **Old Relay settlement guess** (`https://github.com/relayprotocol/relay-protocol`):
  404. The correct repo is `relayprotocol/relay-settlement` (200).
- Nothing else failed: DVD, Ethernaut, v4-periphery, relay-settlement,
  and RustSec advisory-db all fetched successfully via the proxy.
