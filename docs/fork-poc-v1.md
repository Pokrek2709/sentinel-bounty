# Fork-based PoC v1 — re-run a PoC on real mainnet state with Anvil

Status: **procedure v1, proven on the round-147 SSV O-1 re-run (attack FAIL — `StateChangeDuringStaticCall`; control PASS)**.
Date: 2026-12-02. This doc records the repeatable procedure for
running a Foundry PoC against a fork of live mainnet state: start a
local Anvil fork node, run the PoC test against it, and quantify the
loss on real state instead of on a fresh local deployment. Both the
fork fetch and the test are read-only with respect to mainnet — no
transaction is signed or sent, no funds move, nothing is submitted.

Numbers in this doc are measured values from Builder A's proof run
(round 147) and the coordinator's independent re-run, or quoted
from round 146 (cited). Nothing in this doc invents a measurement:
a value is either measured here or marked as not measured.

## 1. Goal

A local-only PoC proves a mechanism can execute. It does not prove
the mechanism matters on the deployed contract: the deployed
configuration (caps, counts, balances, guardian sets) may make the
effect zero, or much larger than the local setup suggests. A fork PoC
closes that gap for EVM targets:

- Re-run a killed/uncertain PoC against the **deployed** contract at
  its **live** configuration, so the verdict (attack succeeds / fails)
  is about the real target, not a fresh deployment.
- Quantify exposure with read-only calls on the fork (counts, caps,
  balances before and after the attack step), producing the
  "definite loss" figure a bounty program asks for — the number is
  still assessed manually (economic impact is not automated), but it
  is measured, not estimated.

The round-147 proof run re-runs the round-142 SSV O-1 PoC (see §5):
the expected verdict is the same as the local run — attack fails —
because the killing fact (`isWhitelisted` is `view`, so the call is
STATICCALL) is a property of the deployed bytecode, not of the test
setup. If the fork run disagrees with the local run, that
disagreement is the finding of the round, not a reason to re-run
until it agrees.

## 2. Prerequisites (verified)

### 2.1 Foundry 1.9.0

`anvil`, `cast`, `chisel`, `forge`, `foundryup`, `solar` are present
in `~/.foundry/bin/` — no installation, no Docker. Verified in this
round:

```sh
~/.foundry/bin/anvil --version   # anvil Version: 1.9.0
~/.foundry/bin/forge --version   # forge Version: 1.9.0
~/.foundry/bin/cast --version    # cast Version: 1.9.0
```

All three report commit `6056c5845d34205a83cf7108042adb137325c9df`.
If the binaries are missing after a VM restart, reinstall with
`foundryup` before proceeding; do not substitute a different
Foundry version without recording it, because fork behaviour and
test output are version-sensitive.

### 2.2 Egress proxy

All outbound traffic goes through the platform egress proxy. Export
it in every shell that runs `anvil` or `forge`:

```sh
export HTTPS_PROXY=http://hatch-egress-proxy:3128
```

`scripts/fork-poc.cjs` refuses to run without it, and refuses any
proxy that is not `hatch-egress-proxy:3128` (see §4). The VM's
exported value may carry userinfo (credentials); the helper checks
only host and port and never prints the value.

### 2.3 RPC reachability — the allowlist

Measured in round 146 (25 s timeout per endpoint, through the
proxy):

| RPC URL | Result | Latency / note |
|---|---|---|
| `https://ethereum.publicnode.com` | responds | 477 ms, block 26541576 |
| `https://eth.llamarpc.com` | timeout, no output | 25 s (`timeout` rc 124) |
| `https://rpc.ankr.com/eth` | timeout, no output | 25 s (rc 124) |
| `https://cloudflare-eth.com` | timeout, no output | 25 s (rc 124) |
| `https://eth.drpc.org` | timeout, no output | 25 s (rc 124) |

Only `ethereum.publicnode.com` was usable, so the fork source is
exactly that URL — hardcoded as the allowlist in
`scripts/fork-poc.cjs`. If it stops responding, re-run this table
before trusting any other endpoint, and do not silently fall back to
an untested one. Re-run in this round: `ethereum.publicnode.com`
responded, block 26541757 (2026-12-02T10:12:45Z); coordinator
re-check later the same day: block 26541901. Latency was not
re-measured in this round (round 146 measured 477 ms).

Archive limitation (measured in round 146): `cast code --block
26428631` against publicnode fails for every address with HTTP 403
`{"code":-32602,"message":"Archive requests require a personal
token..."}`. Historical-block reads therefore need a personal-token
RPC, which was not provisioned. **The fork is latest-block only**:
no `--fork-block-number`, no pinned block. The helper refuses any
`--block` value for exactly this reason.

## 3. The two fork paths

There are two ways to test against forked state. Both read the same
live state; they differ in what runs the test.

### 3.1 Path A — Anvil as a fork node + `forge test --fork-url` (the round-147 path)

Anvil serves the fork on localhost; the Foundry test talks to the
local node, and Anvil fetches any state it does not yet hold from
the allowlisted RPC through the proxy. This is the path the helper
drives (proven by the coordinator's end-to-end `--run` re-run) and
the path the O-1 re-run uses (Builder A's proof run used the same
commands by hand; the coordinator's re-run used the helper),
because the PoC test needs Anvil's local node (impersonation, time
control, and fork-state inspection are available there, and the
test's RPC traffic never touches the public endpoint directly).

Exact commands (verbatim — also what the helper prints and runs):

```sh
export HTTPS_PROXY=http://hatch-egress-proxy:3128
~/.foundry/bin/anvil --fork-url https://ethereum.publicnode.com --port 8545 --host 127.0.0.1
```

In a second shell, in the Foundry project directory:

```sh
export HTTPS_PROXY=http://hatch-egress-proxy:3128
~/.foundry/bin/forge test --fork-url http://127.0.0.1:8545 --match-path <test-file> [--match-test <name>]
```

Expected output: Anvil prints its startup banner with the fork URL
and the fork block number; record the block number — it is the
state the whole run is measured against. `forge test` prints the
usual per-test PASS/FAIL lines and a summary. Stop Anvil with
Ctrl-C (or SIGTERM) when done; the helper's `--run` does this
automatically.

Notes:

- `--host 127.0.0.1`: the fork node is never exposed beyond this
  machine. Do not bind `0.0.0.0`.
- No `--fork-block-number`: latest block, by design (§2.3).
- No private key, no `--broadcast`, no `--send`: a fork test
  cannot sign or send a mainnet transaction. If a test needs a
  funded caller, fund it on the fork (`anvil` default accounts, or
  `cast`/`vm.deal` inside the test) — never with a real key.
- Record the Anvil startup time and the `forge test` wall time;
  the round's timing figures are an Anvil fork-sync of ≈16 s
  (derived: ≈22 s total helper wall minus 5.9 s forge test,
  including the initial fork-state fetch) and a `forge test` of
  5.9 s through the fresh Anvil node (1.7–1.9 s on later direct
  runs, once state was cached).

### 3.2 Path B — `forge test --fork-url <public RPC>` directly

```sh
export HTTPS_PROXY=http://hatch-egress-proxy:3128
~/.foundry/bin/forge test --fork-url https://ethereum.publicnode.com [--match-path <test-file>]
```

Forge fetches forked state itself, through the proxy. This path is
simpler (one process, no local node) and is acceptable for a quick
re-run, but it is **not** the round-147 path: every RPC call goes to
the public endpoint, there is no local node to inspect or control,
and a flaky public RPC fails the whole test run instead of only the
initial fork fetch. Use Path B only when Path A is unavailable, and
record which path was used — the two paths must agree on verdict,
and a disagreement is reported, not papered over.

## 4. Offline helper

`scripts/fork-poc.cjs` validates the fork configuration and prints
(or, with `--run`, executes) the exact Path-A commands. It never
touches the network itself: validation is pure string checks, and
execution is two subprocesses (`anvil`, then `forge test`) whose
output is forwarded to stdio. Tests: `tests/fork-poc.test.js`
(16 tests, offline only — no network, no subprocess).

```sh
# Dry-run (default): validate + print the exact commands.
node scripts/fork-poc.cjs [--test <path>] [--match-test <name>] [--port <n>] [--remappings <prefix=path>]

# Execute: start anvil, wait for the fork node, run forge test, stop anvil.
node scripts/fork-poc.cjs [--test <path>] [--match-test <name>] [--port <n>] [--remappings <prefix=path>] --run
```

`--remappings <prefix=path>` (repeatable) is accepted and passed
through to `forge test`: it is needed when the test imports a
library the project does not list in `foundry.toml` (the round-147
PoC needs `forge-std/=/tmp/forge-std/src/`). The helper must be
run from the Foundry project directory — there is no `--project`
flag; `forge test` runs in the current directory.

Exit code: 0 success (dry-run printed, or `--run` tests passed),
1 validation failure or a failed fork/test run, 2 usage error.

Refusals (each with a plain error message, exit 1):

- `--rpc-url` anything other than exactly
  `https://ethereum.publicnode.com` (the round-146 allowlist).
- `--block <n>` — any value: latest-block mode only (archive RPC
  returns HTTP 403, §2.3).
- `HTTPS_PROXY` unset, unparseable, or pointing at any host:port
  other than `hatch-egress-proxy:3128`.
- `--port` outside 1–65535, or an empty `--test` / `--match-test`.

The helper prints the proxy host:port only in error messages; it
never prints the `HTTPS_PROXY` value itself.

## 5. Re-running the SSV O-1 PoC on the fork (round-147 proof run)

Background (round 142, `docs-archive/ssv-network-audit-r142.md` §O-1): the
hypothesized attack is a reentrant validator registration through a
malicious whitelisting contract — the attacker re-enters
`registerValidator` from inside `isWhitelisted`, and the outer call
writes back a stale memory copy of `operator.ethValidatorCount`,
erasing the inner increment. Verdict in round 142: **KILLED by
PoC**. `ISSVWhitelistingContract.isWhitelisted` is declared
`external view`, so the compiler emits STATICCALL for the call at
`OperatorLib.sol:204`, and a state-changing re-entry inside that
static call reverts with `StateChangeDuringStaticCall`. Local Foundry
PoC (`contracts/test/O1ReentrancyPoC.t.sol` in the round's working
copy, forge 1.9.0): the attack test reverts (`EvmError: Revert`,
backtrace `MaliciousWhitelisting.fallback` →
`SSVValidators.registerValidator` →
`SSVNetwork.registerValidator`), while the control test (benign
whitelisting contract) passes and all four operator counts equal 1.
The coordinator re-ran the suite independently with the identical
result.

### 5.1 Procedure (exact steps)

1. Check out the SSV source at the audited tag (v2.0.0, commit
   `27c9d572…`) into a working copy outside the repo, exactly as in
   round 142. Place the O-1 PoC test in the working copy at the
   same path (`contracts/test/O1ReentrancyPoC.t.sol`).
2. Run the PoC against the fork: the test deploys fresh SSV
   contracts on the forked state (identical to the round-142
   local setup — same working copy, same test file), so the
   re-run proves the verdict holds under live mainnet chain
   configuration (real block number, real chain ID), not only
   on a fresh local chain. The test does NOT call the deployed
   proxy: the re-entrant registration runs against the freshly
   deployed instance on the fork.
   The deployed contract was instead verified read-only in
   this round (round-147 Builder A §4): deployed SSVNetwork
   proxy `0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1`,
   implementation `0xa72a8F31163d74D708664493d09167dfa13008E9`
   (EIP-1967 slot, `getVersion()` = `v2.0.0`, owner
   `0xb35096b074fdb9bBac63E3AdaE0Bbde512B2E6b6`), SSV token
   `0x9D65fF81a3c488d585bBfb0Bfe3c7707c7917f54`, views
   `0xafE830B6Ee262ba11cce5F32fDCd760FFE6a66e4`. The deployed
   implementation bytecode matches the audited source after
   immutable masking + metadata strip
   (`match-after-immutable-mask`, keccak
   `0xab5aff89…` on both sides), so the killing fact
   (STATICCALL on the `view` call) is a property of the
   deployed bytecode, not of the test setup. An impersonation
   attack against the deployed proxy was NOT attempted: it
   would repeat the same proof at high cost (a new test file
   in the working copy or raw impersonated transactions
   against live operator state). Recorded as not done, not
   as a failure.
3. Validate and print the commands (dry-run first). Run from the
   Foundry project directory (the helper has no `--project` flag;
   `forge test` runs in the current directory):
   ```sh
   export HTTPS_PROXY=http://hatch-egress-proxy:3128
   node ~/workspace/custom-skills/sentinel-bounty/scripts/fork-poc.cjs --test contracts/test/O1ReentrancyPoC.t.sol --remappings "forge-std/=/tmp/forge-std/src/"
   ```
   (The `--remappings` flag is needed here because the working
   copy's `foundry.toml` does not list forge-std; without it
   `forge test` fails with `Source "forge-std/Test.sol" not found`.)
4. Run Path A:
   ```sh
   node ~/workspace/custom-skills/sentinel-bounty/scripts/fork-poc.cjs --test contracts/test/O1ReentrancyPoC.t.sol --remappings "forge-std/=/tmp/forge-std/src/" --run
   ```
   Or run the two commands from §3.1 by hand in two shells (Builder
   A's proof run used the manual commands; the coordinator's
   independent re-run used the helper's `--run`). Fork block
   numbers for this round: Path A (Anvil node) block 26541758;
   Path B (direct, `forge test --fork-url
   https://ethereum.publicnode.com`) block 26541799; coordinator
   re-runs: helper block 26541904, direct `-vvv` block 26541908.
   All four runs agree on verdict.
5. Record the full `forge test` output (raw output in the round
   work files, not in the repo).

### 5.2 Expected result

- Attack test: **FAIL (revert)** — the same `StateChangeDuringStaticCall`
  revert as the local run. Actual result: FAIL —
  `EvmError: Revert`, trace `MaliciousWhitelisting::fallback
  [staticcall]` → `[StateChangeDuringStaticCall]`, in all four
  runs (Builder A paths A/B, coordinator helper re-run and
  direct `-vvv` re-run). Gas 57460127 in three runs; 57404239
  in the helper run at block 26541904 (same verdict and trace;
  the 0.1% gas difference across fork blocks was not
  investigated — it does not affect the verdict).
- Control test (benign whitelisting contract): **PASS**, all four
  operator counts equal 1. Actual result: PASS in all four runs
  (gas 715304, log `control: benign whitelisting registration
  succeeds, all counts == 1`).
- Timing: Anvil fork-sync ≈16 s (derived, see §3.1) /
  `forge test` 5.9 s via the fresh Anvil node, 1.7–1.9 s on
  direct runs.
- Exit code: the O-1 PoC's expected summary is `1 passed;
  1 failed` and forge exits 1 — that IS the expected result
  (the attack test asserts a bug that does not happen), not a
  workflow failure. The helper returns forge's exit code
  unchanged, so `--run` for this PoC exits 1 on success.

If the fork run disagrees with the local run (attack passes, or
control fails), stop: the disagreement is reported to the
coordinator as the round's finding, with the full raw output. Do
not adjust the test until it agrees.

## 6. Quantifying exposure (read-only)

When a PoC *can* execute on the fork (a future candidate, not O-1),
quantify the loss with read-only calls on the forked state — the
same `cast call` discipline as
`docs/scope-completeness-v1.md` §3, pointed at the local fork node
so the reads are reproducible against the recorded fork block:

```sh
export HTTPS_PROXY=http://hatch-egress-proxy:3128
# Against the LOCAL fork node (port from §3.1), never the public RPC:
cast call <contract> "<signature>" <args> --rpc-url http://127.0.0.1:8545
# Record the fork block before and after the reads:
cast block-number --rpc-url http://127.0.0.1:8545
```

Rules:

- Read the state **before and after** the attack step in the same
  fork session (same fork block range); values move between blocks
  once a market is live.
- The exposure figure is the difference between the two reads
  (e.g. count/cap/balance delta), stated with the exact calls and
  raw values — never a rounded estimate, never a projection to a
  larger balance. If the figure is zero, say zero.
- A measured figure is evidence for a manual severity assessment,
  not an automated severity verdict: economic impact stays manual
  (Track C report standard v2), and a state change is not a finding
  without a PoC and a duplicate check.
- O-1 exposure figure for this round (the attack cannot execute,
  so the realized loss is zero): 383 of 2,364 operators use an
  external whitelisting contract (46 distinct contracts); their
  validator slots total 58,952 (operator-slots, double-counted —
  one validator registers on 4+ operators; the true network
  validator count is 57,143); the largest whitelisted operator
  holds 2,991 validators, 9 below the 3,000 cap. This is a
  counterfactual ceiling — the surface that would have been
  exposed had the re-entry been possible — not a loss. Realized
  loss through O-1: **0**.

## 7. Limitations — what this round did NOT measure

- **Latest block only.** No pinned-block fork, no historical state
  (§2.3). A PoC that depends on state at a specific past block
  cannot be run this way until a personal-token RPC is provisioned.
- **EVM only.** The fork is an Anvil mainnet fork. Non-EVM targets
  (devnets, other chains' execution environments) remain out of
  reach — the round-143–148 plan's gap #6 is closed for EVM
  targets only.
- **One RPC provider.** Every fork fetch goes through the single
  allowlisted endpoint. A single provider is a single point of
  trust for the forked state; cross-checking the same fork against
  a second provider is still open work for a later round.
- **Fork state is a snapshot, not the chain.** State fetched at
  fork time is frozen in the local node; later mainnet blocks do
  not update it. A verdict is "true at fork block 26541758
  (Path A) / 26541799 (Path B)", not "true now" — re-run against a
  fresh fork if the verdict is ever re-checked.
- **No mainnet execution, ever.** The fork node and the test run
  locally; nothing in this workflow signs, broadcasts, or sends a
  mainnet transaction. Any procedure that needs one is out of scope
  for this doc and needs the user's explicit go-ahead first.

## 8. Reproduction checklist (for the next round)

1. Re-run the §2.3 RPC table; record which endpoint responded and
   the block number. Refuse any endpoint that is not the
   allowlisted one.
2. Re-run `node scripts/fork-poc.cjs` (dry-run) and confirm the
   printed commands match §3.1 verbatim.
3. Re-run the §5 O-1 PoC on a fresh fork; record the fork block,
   the attack/control verdicts, and the operator counts. Expect
   the same verdicts as round 142 and this round; any change is
   reported, not adjusted away.
4. For a new PoC candidate, follow §6: before/after read-only
   calls on the local fork node, exact raw values, exposure figure
   stated as a measured delta — or zero, stated as zero.
