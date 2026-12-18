# Corpus sources (round 149; Python/PHP added round 168; Solidity synthetic added round 169; digest-scope label added round 171); fee-cap label changed round 172; DVD flaw-shape notes added round 173; uniswap-c1 caught round 174; modifyLiquidities verdict round 176; round-182 detector labels (G-22); Chainlink VRF labels added round 204

Ground-truth labelled corpus for Sentinel detectors. All fetches done
2026-12-02 via proxy `http://hatch-egress-proxy:3128` unless noted.
Only vulnerable files were copied into `corpus/` — no `.git`, no
`node_modules`, no test/lib trees. Total corpus size 208,207 bytes
(196,236 at HEAD before round 172 + 74 bytes labels.json growth +
2,558 bytes SOURCES.md growth, round 172; + 2,194 bytes labels.json growth +
421 bytes SOURCES.md growth, round 173; + 556 bytes labels.json growth + 102 bytes SOURCES.md growth, ; + 2,154 bytes labels.json growth + 103 bytes SOURCES.md growth, round 176; + 2,573 bytes labels.json growth + 1,236 bytes SOURCES.md growth, round 182.)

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
- Flaw-shape notes for all 8 labels (round 173, G-22): see
  `docs/corpus-v1.md`, "DVD flaw-shape notes (round 173, G-22)" — each
  note names the flaw shape, the file:line pins, why no detector
  covers it, and the rule class that would be needed. DVD recall stays
  "not measured", never restated as 0%.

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

## 4. Relay — 5 labels, 4 files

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

### 4c. Relay settlement, second label on RelayExecutor.sol (round 171, G-20)

- No new file was copied: the digest-scope label `relay-r-e1-digest`
  reuses the existing corpus file `relay/r-e1/RelayExecutor.sol`.
- Label source: same as `relay-r-e1` — `SUBMISSION-R-E1.txt`
  (relay-settlement, main @ `b2f3e0e5fba9381293f030ef340ffb4872687fcf`,
  2026-09-11; file `contracts/RelayExecutor.sol`).
- Flaw: the EIP-712 digest `_executeAndWithdrawRequestDigest` (:364)
  binds 12 request fields (inChainId, inCurrency, outChainId,
  outCurrency, outAmountMinimum, depository, orderAddress, receiver,
  data, fees, nonce, deadline) but does NOT bind the resolver address
  (`callResolver`) or its payload (`callResolverData`), which are
  solver-supplied `execute` parameters (:146-147), not fields of the
  `ExecuteAndWithdrawRequest` struct. A mempool front-runner can call
  `execute` first with its own resolver using the same signed request
  and capture the solver spread. Confirmed by Foundry PoC 2/2 tests
  (see `relay-r-e1`).
- This is a SECOND finding on relay-r-e1 under a different rule for a
  different flaw: the `relay-r-e1` label (solidity-access-control,
  G-07) is UNCHANGED and still measures cross-function tracking; the
  new label measures digest-scope (`solidity-digest-scope`, G-20).
  CWE-347 was chosen for the label (incomplete coverage of the signed
  data in the EIP-712 digest); the detector doc (Builder A) did not
  exist yet when the label was written, so the coordinator is to align
  the CWE if Builder A chose a different one.

### 4d. Relay settlement, fee-cap label change on b-01 (round 172, G-21)

- No new file was copied and no label was added: the `relay-b-01`
  label changes `detector-expected` from null to
  `solidity-fee-cap`, the new detector from Builder A this round.
- Label source: same as before — `SUBMISSION-B-01.txt`
  (relay-settlement, main @ `b2f3e0e5fba9381293f030ef340ffb4872687fcf`,
  2026-09-11; file `contracts/payload-builders/LighterVmPayloadBuilder.sol`).
- Flaw (unchanged): `buildPayload` (:95) passes `input.usdcFee`
  through `_buildTransferPayload` (:270) into the signed
  `LighterTransferRequest` with no upper-bound check — the fee
  lands verbatim at :292 (`usdcFee: input.usdcFee`) and is paid
  from the shared Lighter depository balance, while only
  `params.amount` is burned from the spender's own Hub balance.
  `amount` passes through `_toUint64` (:329, width check), so it
  is not part of this finding. Confirmed by Foundry PoC 3/3
  tests (see `relay-b-01`).
- Only `detector-expected` and `note` changed in the label:
  `function` stays `buildPayload`, CWE stays CWE-770, flaw text
  unchanged.
- Correction (round 172): the round-171 header stated a corpus
  total of 196,318 bytes, but the true total at HEAD 386300a is
  196,236 bytes — the round-171 `labels.json` growth was 1,901
  bytes, not 1,983 (82 bytes overstated). Verified from git
  objects: `git ls-tree -r -l HEAD -- corpus` sums to 196,236,
  and `git show HEAD~1:corpus/labels.json | wc -c` gives 31,594
  against 33,495 at HEAD. The `SOURCES.md` growth of 1,566
  bytes stated for round 171 checks out exactly. The round-172
  total in the header is built on the corrected 196,236 base.
- Verification pending: when this label was written the
  `solidity-fee-cap` detector file was not yet in the tree, so
  the name comes from the round brief and is NOT yet checked
  against the detector registry (see "Detector-name
  verification" below). The recall harness refuses a label
  whose expected detector is unregistered
  (`MEASURE_RECALL_UNKNOWN_DETECTOR`), so the post-change
  recall run must be re-done by the coordinator after Builder
  A's detector lands and is registered. The FP sweep for the
  new detector is likewise pending.

### 4e. Round-182 detector labels (round 182, G-22)

- No new file was copied and no label was added: 5 labels change
  `detector-expected` from null to a new round-182 detector —
  `dvd-truster` and `dvd-climber-timelock` to
  `solidity-arbitrary-call`, `ethernaut-dex` to
  `solidity-spot-price`, `dvd-unstoppable` to
  `solidity-strict-balance-equality`, `ethernaut-king` to
  `solidity-push-payment-dos`.
- Label sources unchanged (DVD v4 challenge files, Ethernaut
  level files — see §1 and §2); `function` stays null, CWE and
  flaw text unchanged.
- Verification (coordinator, 2026-12-04): each new detector was
  run against its labeled file before labeling — Truster
  `flashLoan` 1 finding, ClimberTimelock `execute` 1 finding,
  Dex `getSwapPrice` 1 finding, UnstoppableVault `flashLoan` 1
  finding, King `receive` 1 finding — and the names are checked
  against the detector registry (all four registered in
  `src/detection/detector.js`, named in the CLI help and in
  `SKILL.md`). Recall post-change: 34/34 (100%), no-detector 7.
  FP sweep post-change: 24 findings, unchanged — zero new
  findings from the four new detectors.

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

## 5. Rust / RustSec — 6 labels, 6 files (3 SYNTHETIC + 3 REAL-CRATE excerpts)

### 5a. Round 149 — 3 SYNTHETIC files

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

### 5b. Round 170 (G-19) — 3 REAL-CRATE excerpts

- Advisory DB re-cloned (shallow, `--filter=blob:none`, via proxy
  `http://hatch-egress-proxy:3128`), HEAD
  `95ffa3a6ea9f8b8b614bc6c85eff2937f9cc758b` (2026-12-03). The clone
  result was flagged by an execution-risk check, so no advisory-db
  file was copied into the repo and no git command was run inside the
  clone afterwards; advisories were read as plain text only, and the
  crate code below comes from crates.io tarballs, not from the clone.
- Advisory search: 17 advisories mention `unwrap`, 9 mention
  `.unwrap()` literally, 1 mentions `.expect(`. Fifteen of the 17
  were rejected because the unwrap text is incidental to the flaw,
  not the flaw mechanism (yottadb RUSTSEC-2021-0022 use-after-free,
  rust-embed RUSTSEC-2021-0126 directory traversal, lopdf
  RUSTSEC-2026-0187 stack overflow, jxl-grid RUSTSEC-2026-0151
  integer overflow, gix-features RUSTSEC-2025-0021 SHA-1 collision,
  futures-task RUSTSEC-2020-0061 NULL dereference, crayon
  RUSTSEC-2024-0018 uninitialized memory, anyhow RUSTSEC-2026-0190
  downcast aliasing, rust-crypto RUSTSEC-2022-0011 AES miscomputation,
  zip-extract RUSTSEC-2025-0172 unmaintained notice, bun_collections
  RUSTSEC-2026-0309 null dereference, openssl RUSTSEC-2026-0463
  out-of-bounds write in `aes::unwrap_key`, sequoia-openpgp
  RUSTSEC-2025-0136 underflow in `aes_key_unwrap`, zip
  RUSTSEC-2026-0546 path traversal via `extract_unwrapped_root_dir`).
  nftnl RUSTSEC-2025-0126 heap overflow was rejected separately: its
  `.expect()` is in the fix, not the flaw. viperjs
  RUSTSEC-2026-0236 panics via `unwrap_or_default`, which the
  detector's `.unwrap()` regex does not match, so it cannot be
  represented by `rust-unwrap-expect` either.
- The three kept advisories name unwrap/expect as the flaw mechanism:
  quinn-proto RUSTSEC-2026-0037 (CVE-2026-31812, panic via `unwrap()`
  in transport-parameter parsing), libp2p-quic RUSTSEC-2026-0525
  (CVE-2026-61544, panic via `.expect()` on a re-parsed certificate),
  macroquad RUSTSEC-2025-0035 (GHSA-gg76-hg3v-5q6c, pervasive mutable
  statics, use-after-free in safe code; patched = []).
- Crate code fetched as tarballs from
  `https://static.crates.io/crates/<crate>/<crate>-<version>.crate`
  (all HTTP 200 via the proxy); each tarball's SHA-256 was verified
  against the crates.io index before any file was used:
  quinn-proto 0.11.13
  `f1906b49b0c3bc04b5fe5d86a77925ae6524a19b816ae38ce1e426255f1d8a31`,
  libp2p-quic 0.13.0
  `8dc448b2de9f4745784e3751fe8bc6c473d01b8317edd5ababcb0dec803d843f`,
  macroquad 0.4.16
  `1cbd54d99d4d3ac59deed7ee4927bbbf4eb33a55635530af3be9395a55746090`.
  Versions are the vulnerable ones named by the advisories (quinn-proto
  patched >= 0.11.14, libp2p-quic patched >= 0.13.1, macroquad unpatched).
- Each corpus file is a VERBATIM excerpt of one vulnerable function (or
  declaration + accessor) from the named crate version — no lines
  edited, no lines reordered, surrounding code omitted, nothing added;
  excerpt byte-identity was verified with `diff` against the extracted
  tarball. File headers state REAL-CRATE with the exact file, line
  range, version, and tarball SHA-256. Header comments were scrubbed
  of detector-matchable text (no `.unwrap()`, `.expect(`, or
  `static mut` literal in any header), so every finding comes from the
  excerpted code, not the header — same rule as the r166
  `next_power_of_two` header check.
- `rust/RUSTSEC-2026-0037/quinn-transport-params.rs` —
  `TransportParameters::read`, `src/transport_parameters.rs:407-532`
  in quinn-proto 0.11.13. The two unwrap sites (original-file lines
  472, 479) are exactly the lines fix PR quinn-rs/quinn#2559 changed
  (`.unwrap()` → `r.get()?`, verified via the GitHub API); `r.get()`
  returns `Result<T, UnexpectedEnd>` (`src/coding.rs:103-108,16`), so
  a truncated parameter value panics on peer-controlled input. CWE-754.
- `rust/RUSTSEC-2026-0525/libp2p-remote-peer-id.rs` —
  `Connecting::remote_peer_id`, `src/connection/connecting.rs:53-69`
  in libp2p-quic 0.13.0. All four expect calls (original-file lines
  59, 61, 64, 66) are exactly the calls fix commit
  `212f3774af048e2cecfb2e6b1e08477685e52b22` replaced with error
  returns (verified via the GitHub API); the advisory's flaw is the
  certificate-parse expect at original-file line 66. CWE-754.
- `rust/RUSTSEC-2025-0035/macroquad-profiler-static-mut.rs` —
  `static mut PROFILER` + `get_profiler`, `src/telemetry.rs:1-22` in
  macroquad 0.4.16. The declaration is module-level, handed out as a
  mutable reference from safe code with no synchronization. CWE-362.
  The label carries `function: null`: the flaw site sits outside
  every function, so the detector emits no `enclosing_function` for
  it and the harness location paths (which only match evidence lines
  inside a function span) cannot pin it — no function name can pin
  this site, and pinning the accessor would be false ground truth.
  The file holds exactly one `static mut` declaration; the detector's
  second finding on the file is the return-type text in the
  `get_profiler` signature (detector noise on real code, recorded in
  the label note), so the catch rests on the declaration.
  Measurement finding: the harness has no match path for a
  module-level (non-function) flaw site.
- Detectors expected (verified to exist in `src/detection/detector.js`):
  `rust-unwrap-expect` (x2), `rust-static-mut` (x1).

## 6. Python / CVE — 2 labels, 2 SYNTHETIC files (round 168, G-17)

- Pattern sources (read in full via web search, 2026-12-03):
  CVE-2024-50050 — Llama Stack deserialized data received over a
  network socket with pickle; a crafted pickle payload executes
  arbitrary code during unpickling. Fixed at revision
  `7a8aa775e5a267cf8660d83140011a0b7f91e005` by switching to JSON.
  NVD record: https://nvd.nist.gov/vuln/detail/CVE-2024-50050
  CVE-2023-24816 — `IPython/utils/terminal.py` fell back to
  `os.system("title " + title)` when ctypes was unavailable, so
  shell metacharacters in the title execute arbitrary commands.
  Fixed in IPython 8.10.0. NVD record:
  https://nvd.nist.gov/vuln/detail/CVE-2023-24816
- The two `.py` files are SYNTHETIC minimal reproductions of the
  pattern each CVE describes, not the projects' actual source:
  `python/CVE-2024-50050/pickle-loads.py` (`load_session` calls
  `pickle.loads(data)` on a tainted parameter) and
  `python/CVE-2023-24816/ipython-set-term-title.py`
  (`set_term_title` calls `os.system("title " + title)`). Each file
  header and its label say so (`note: SYNTHETIC ...`). Function
  names are the reproduction's own (`load_session`,
  `set_term_title`); the IPython one mirrors the CVE's function
  name, the Llama Stack one is a minimal stand-in for the socket
  handler. CWEs: CWE-502, CWE-78.
- Detectors expected (verified to exist in `src/detection/detector.js`):
  `tainted-pickle` (x1), `tainted-py-command-execution` (x1).

## 7. PHP / DVWA — 2 labels, 2 SYNTHETIC files (round 168, G-17)

- Repo: https://github.com/digininja/DVWA
- Commit (main HEAD at fetch time, verified via GitHub API
  `GET /repos/digininja/DVWA/commits?per_page=1`, 2026-12-03):
  `502ac150ce37c20ca6e04cab7c5ca959f315f2d0` (2026-11-17, merge PR
  #782). A shallow `git clone --depth 1` of the repo also succeeded
  the same day, but the execution-risk check on the clone result
  blocked copying any of its files into the repo, so NO DVWA file
  was copied verbatim (see "Not checked").
- Pattern sources (read in full from the clone, plain text view):
  `vulnerabilities/sqli/source/low.php` — `$id = $_REQUEST['id']`,
  then `$query = "SELECT ... WHERE user_id = '$id';"` passed to
  `mysqli_query` with no escaping; `vulnerabilities/exec/source/low.php`
  — `$target = $_REQUEST['ip']`, then
  `shell_exec('ping  -c 4 ' . $target)` with no escaping.
- The two `.php` files are SYNTHETIC minimal reproductions of the
  DVWA low.php patterns, not DVWA's actual source files:
  `php/DVWA-sqli/search-users.php` (`search_users` interpolates
  `$_REQUEST['id']` into a query and calls `$db->query($query)`)
  and `php/DVWA-exec/ping-host.php` (`ping_host` concatenates
  `$_REQUEST['ip']` into `shell_exec('ping -c 4 ' . $target)`).
  Each file header and its label say so. The wrapping in a named
  function is deliberate: both DVWA files are top-level code with
  no function to pin, and every G-17 label must carry a function
  pin. CWEs: CWE-89, CWE-78.
- Detectors expected (verified to exist in `src/detection/detector.js`):
  `tainted-php-sql-injection` (x1), `tainted-php-command-execution` (x1).

## 8. Solidity / synthetic — 8 labels, 8 SYNTHETIC files (round 169, G-18)

- No real-file fetch was attempted this round: the eight files are
  SYNTHETIC minimal reproductions of documented vulnerability
  patterns (each file header and its label say so), following the
  Rust synthetic-file rule from round 149 and the Python/PHP rule
  from round 168. Each file holds one vulnerable function, each
  label carries a function pin, and each file was verified to parse
  clean under `src/detection/sol-parser.js` before labeling
  (G-04/G-05; the r150 blindness must not repeat).
- Pattern sources (documented patterns, not project source):
  `sol-unprotected-initializer-01.sol` — `initialize(address)`
  external with neither the OpenZeppelin `initializer` modifier
  nor any access control (CWE-862; SWC-112 initialization half;
  cf. the Parity multisig wallet initialization incident and the
  OpenZeppelin Initializable warning that `initialize` must be
  protected); `sol-rounding-01.sol` — `claimRewards` computes
  `amount / totalShares * sharePrice`, divide-before-multiply so
  integer truncation throws the remainder away before the
  multiplication (CWE-682; cf. ERC-4626 / vault share-price
  rounding discussions; the detector's documented safe shape is
  multiply-first divide-last); `sol-tx-origin-01.sol` —
  `withdraw` gates on `require(tx.origin == owner)` (CWE-862,
  SWC-115; cf. the OpenZeppelin Ethernaut "Telephone" level);
  `sol-oracle-dependence-01.sol` — `collateralValue` values
  collateral off one feed's `latestAnswer()` with no TWAP,
  median, or staleness check (CWE-829; cf. the October 2020
  Harvest Finance attack, where a single Curve pool price was
  moved by flash loan and deposits were valued off the moved
  price); `sol-signature-replay-01.sol` — `claim` verifies an
  `ecrecover` signature over a message with no nonce, no
  deadline, and no EIP-712 domain separator (CWE-294, SWC-121);
  `sol-unchecked-call-01.sol` — `withdraw` forwards ETH with a
  bare `.call{value: amount}("")` and discards the returned bool
  while debiting the balance (CWE-252, SWC-104); `sol-cross-
  function-reentrancy-01.sol` — `settle` performs a `.transfer`
  and then reads `pending[msg.sender]`, while `fund()` and
  `adjust()` write `pending` and `settle()` itself never writes
  it after the call (CWE-841, SWC-107); `sol-unchecked-erc20-
  transfer-01.sol` — `pay` calls bare `token.transfer(to,
  amount)` and discards the returned bool while recording the
  payout (CWE-252, SWC-104 ERC20 variant).
- Detectors expected (verified to exist in `src/detection/detector.js`):
  `solidity-unprotected-initializer` (x1), `solidity-rounding`
  (x1), `solidity-tx-origin` (x1), `solidity-oracle-dependence`
  (x1), `solidity-signature-replay` (x1), `solidity-unchecked-call`
  (x1), `solidity-cross-function-reentrancy` (x1),
  `solidity-unchecked-erc20-transfer` (x1).
- Harness note: the cross-function file yields 2 findings (one
  per (call, variable, writer) triple — `fund()` and `adjust()`
  both write `pending`), both matching the `settle` label, so
  neither is unknown; this is the detector's designed behavior,
  not a file artifact.

## 9. Chainlink VRF — 4 labels, 3 files (round 204)

- Label source (read first): `docs-archive/chainlink-vrf-audit-r192.md`
  F1–F4 — four findings confirmed by local Foundry PoCs in
  round 192 (F1/F4 `r192-work/poc-c1/`, F2/F3
  `r192-work/poc-d/`).
- Repo: https://github.com/smartcontractkit/chainlink-evm,
  develop commit `871514cabfc82f7cd5a44b5e495f82a69052266f`
  (the round-192 audit pin). No new fetch in round 204: the
  three files were copied from the round-192 local tree
  (`~/workspace/sentinel-bounty/r192-work/chainlink-evm/`)
  and verified byte-identical with `cmp`.
- Files taken: `contracts/src/v0.8/vrf/SubscriptionAPI.sol`
  (19,887 bytes), `VRFV2PlusWrapper.sol` (30,291 bytes),
  `VRFCoordinatorV2_5.sol` (31,390 bytes) — copied to
  `corpus/chainlink-vrf/` under their bare names.
- All 4 labels carry `detector-expected: null`: a round-204
  probe ran all 18 solidity detectors over each file; the
  findings are the round-192 sweep false positives and none
  matches the labeled flaw (see `docs/corpus-v1.md`,
  "Chainlink VRF labels (round 204)").
- Corpus total after round 204: 294,853 bytes (208,207 +
  81,568 Chainlink files + 5,078 labels.json growth).

## 10. Across + SparkLend manual-class — 5 labels, 4 files (round 213)

- Label sources (read first): local audits
  `~/workspace/bugbounty-defi/across/AUDIT.md` (B-F1, B-F4
  PoC-confirmed in `poc-b1/test/PocB1.t.sol` 3/3; D-01
  confirmed by reading + broadcast deployment artifacts)
  and `~/workspace/bugbounty-defi/sparklend/AUDIT.md`
  (F-03/C-7 PoC 2/2 `poc/test/C7_SavingsDaiOracle.t.sol`;
  F-05/B-F1 PoC 2/2 `poc/test/B_F1_ALMProxyDelegateCall.t.sol`).
- Repos + pins: across-protocol/contracts @
  `fc2edbd3dc417ab6e640e2925e745da7b469aaa6` (local clone
  HEAD re-verified round 213); sparkdotfi/sparklend-deployments
  @ `416c57f6bc08b05a03c6a193a0491bdc252740d6` and
  sparkdotfi/spark-alm-controller @
  `9c7dffe3c1171428684bc63cbbfb17e23b8a7bf3` (commit table
  in the SparkLend audit; local trees carry no `.git`).
  No new fetch in round 213: files copied from the local
  audit trees and verified byte-identical with `cmp`.
- Files taken: `contracts/hub-pool/HubPool.sol` (56,894
  bytes) and `contracts/sp1-helios/SP1AutoVerifier.sol`
  (453 bytes) to `corpus/across/`; `src/SavingsDaiOracle.sol`
  (1,705 bytes) and `src/ALMProxy.sol` (2,434 bytes) to
  `corpus/sparklend/`, all under their bare names.
- All 5 labels carry `detector-expected: null`: a round-213
  probe ran all 22 Solidity detectors over each file; the
  findings are generic shapes that do not match the labeled
  flaws (see `docs/corpus-v1.md`, "Manual-class labels
  (round 213)").
- Corpus total after round 213: 366,768 bytes over 48 files
  (46 labeled code files + `labels.json` + `SOURCES.md`).

## Detector-name verification

Every non-null `detector-expected` in `labels.json` was checked against
the registry in `src/detection/detector.js` (`spec === '<name>'`):
`solidity-access-control`, `solidity-weak-randomness`,
`solidity-reentrancy`, `rust-unchecked-arithmetic`, `rust-transmute`,
`rust-unwrap-expect`, `rust-static-mut`,
`tainted-pickle`, `tainted-py-command-execution`,
`tainted-php-sql-injection`, `tainted-php-command-execution`,
`ts-attestor-balance-delta`, `solidity-unprotected-initializer`,
`solidity-rounding`, `solidity-tx-origin`,
`solidity-oracle-dependence`, `solidity-signature-replay`,
`solidity-unchecked-call`, `solidity-cross-function-reentrancy`,
`solidity-unchecked-erc20-transfer`.
Labels whose flaw has no matching detector use `detector-expected: null`
with the reason in `note`.

Not yet verified (round 172, G-21): `solidity-fee-cap` — named
as `detector-expected` in the `relay-b-01` label, but the
detector file was not in the tree when the label was written,
so the name comes from the round brief and still needs a
registry check once Builder A's detector lands.

## Not checked

- **RustSec advisory-db re-clone flagged by execution-risk check**
  (2026-12-03, round 170): the shallow clone of RustSec/advisory-db
  completed via the proxy (HEAD `95ffa3a6`), but the clone result was
  flagged, so no advisory-db file was copied into the repo and no git
  command was run inside the clone afterwards. Advisories were read as
  plain text only; the three new Rust corpus files come from crates.io
  tarballs (SHA-256-verified), not from the clone — see §5b.
- **DVWA real-file fetch blocked by execution-risk check**
  (2026-12-03, round 168): the shallow clone of digininja/DVWA
  succeeded, but the clone result failed an execution-risk check,
  so no DVWA file was copied into `corpus/` and no further git
  command was run inside the clone. The two PHP files are therefore
  SYNTHETIC reproductions of the low.php patterns (read as plain
  text), with the DVWA commit pinned via the GitHub API instead of
  a local clone. A Python real-file fetch (e.g. PyGoat) was not
  attempted after that block; the two Python files are likewise
  SYNTHETIC reproductions of their CVE-described patterns.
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
  DVWA's HEAD commit was verified via the GitHub API; the two CVE
  records were read via web search (NVD).

## Round 320 addition — synthetic TypeScript async-race label

- `synthetic/ts-async-response-slot-race-01.ts` (label
  `syn-ts-async-response-slot-race-01`): SYNTHETIC minimal
  extraction of the Keeper TON Connect response-routing
  pattern pinned in round 319
  (`docs/keeper-tonconnect-routing-r319.md`;
  TonConnectSubscription.tsx:38-56,91-102,150-161,
  native-bridge.ts:21-30), written for round 320. Not a
  copy of the upstream file; no upstream source was copied
  into the corpus. Negative fixtures (queue/serialization,
  resolve by request id, reject-new-when-busy, single
  normal request) are test fixtures under
  `tests/fixtures/ts-async-response-slot-race/`, not corpus
  labels.
