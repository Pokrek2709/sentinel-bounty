# Detection: Solidity flash-loan balance-repayment v1 (Round 209; ERC20 analogue round 210)

Fifty-eighth real detector, TWENTY-SECOND Solidity
detector: `solidity-flash-loan-balance-repayment` runs a
separate analysis over the Solidity subset AST (NOT the
JavaScript taint engine), flagging a native-ETH flash
loan whose repayment is verified only by the raw
contract balance in a contract whose deposit credits a
claimable internal balance (CWE-841, severity high), one
finding per loan site, at the repayment guard's line.
Built round 209 against the F-04 no-detector label
`dvd-side-entrance`
(`corpus/damn-vulnerable-defi/side-entrance/SideEntranceLenderPool.sol`),
the cross-function conjunction the gap plan
(`docs/detection-gap-plan-v1.md`, F-04) named as design
item (2).

## The flaw is the conjunction

Neither half flags alone:

- A raw-balance repayment check — snapshot
  `address(this).balance`, hand ETH to a borrower
  callback, revert unless the balance is restored — is
  an ordinary guard shape in audited code (the gap plan
  pinned EthenaMinting's balance read as the negative
  that decides a balance-check-only rule).
- A deposit/withdraw ledger — `balances[msg.sender] +=
  msg.value` in a payable deposit, paid back out by a
  withdraw — is ordinary accounting.

Together they are a drain: the borrower repays the loan
by depositing the borrowed ETH. The balance check
passes because the ETH is back in the contract, the
deposit credits the borrower's internal balance, and
the borrower withdraws the same ETH a second time.
Repeating this empties the pool, including other
depositors' funds, in one transaction.

## CWE choice: CWE-841

CWE-841 (Improper Enforcement of Behavioral Workflow):
the loan workflow enforces "balance restored" instead
of "loan repaid", and the deposit path lets the
borrower satisfy the letter of the check while keeping
a claim on the funds. The corpus label
`dvd-side-entrance` already carries CWE-841. Not
CWE-284 (access control is sound — every function is
meant to be permissionless) and not CWE-841's
neighbours in the reentrancy family (no state is read
stale across the callback; the accounting itself is
the flaw).

## The rule

Cross-function within one contract; all three parts
must hold:

1. **Crediting deposit.** A payable entry function
   (external/public, no access modifier) credits a
   state `mapping(address => uint...)` by `msg.value`
   under a `msg.sender` or caller-chosen parameter
   key — directly (`balances[msg.sender] += msg.value`,
   the `= balances[...] + msg.value` form, a
   `msg.value ± adjustment` amount), or through one
   internal helper the entry calls with `msg.sender`
   and `msg.value`.
2. **Claimable withdraw.** A different entry function
   reads the same mapping and sends ETH out (a
   `{value: ...}` call, `.transfer`, `.send`, or
   `safeTransferETH`), proving the credited balance
   can be taken back out.
3. **Balance-verified loan.** An entry function with
   no access modifier that, in source order, snapshots
   `address(this).balance` into a local, makes an
   external call carrying ETH value (the borrower
   callback), and then guards a revert on the raw
   balance being back at or above the snapshot:
   `if (address(this).balance < balanceBefore) revert`,
   `require(address(this).balance >= balanceBefore)`,
   the mirrored comparisons, and a `+ fee` term on the
   snapshot side all count. A strict-equality guard
   (`!=`) is the strict-balance-equality class, not
   this one, and does not count.

Suppressions, each pinned by a test:

- **Pull repayment.** A `transferFrom(...,
  address(this), ...)` in the loan function means the
  loan is repaid by transfer (the ERC3156/Aave shape),
  not by balance — silent even beside a balance check.
- **Shared reentrancy guard.** A reentrancy-guard
  modifier (`nonReentrant` and kin) on both the loan
  and the deposit blocks the deposit inside the
  callback — silent. The guard on the loan alone does
  not suppress: it does not block the deposit.
- **Access control.** An access modifier on the
  deposit (not permissionless) or on the loan (the
  attacker cannot borrow) — silent.

## The ERC20 analogue (round 210)

The same conjunction with a token bound across the
three legs; the finding carries `variant: 'erc20'`
and the token expression in evidence. No corpus
label carries a verified ERC20 side-entrance case,
so none is invented — the shape is pinned by
synthetic fixtures in the detector tests.

1. **Crediting deposit.** An entry function (no
   access modifier) pulls the token in
   (`transferFrom`/`safeTransferFrom` to
   `address(this)`, member or `SafeERC20` library
   form, directly or through one internal helper)
   and credits the mapping by the pulled amount
   under a `msg.sender` or caller-chosen key.
   Crediting the measured balance delta around the
   pull (`received = balanceOf(this) - before`)
   also counts: it credits the same claimable
   amount the borrower deposited, so it does not
   break the conjunction. Share accounting does
   not form the leg: a deposit that mints shares
   (`_mint`, the ERC4626 shape) or credits a
   computed share amount is not a claimable 1:1
   credit and stays silent.
2. **Claimable withdraw.** A different entry reads
   the same mapping and pays the token out
   (`transfer`/`safeTransfer`).
3. **Balance-verified loan.** An entry with no
   access modifier snapshots
   `token.balanceOf(address(this))` into a local,
   transfers the principal out, calls the borrower
   back (an external member call that is not a
   token method and not a library call), and guards
   a revert on the raw token balance being back at
   or above the snapshot (if-revert/require,
   mirrored, `+ fee` term). A loan with no borrower
   callback has no re-entry point and does not
   count.

Token binding: a token expression resolves to a
state-variable key (through a cast such as
`IERC20(tokenAddress)` or a local alias) or to a
caller-chosen parameter. State-variable tokens
must be the same in all three legs — a deposit or
withdraw in a different token forms no conjunction
and stays silent. A parameter token binds to the
other legs' token, because the attacker passes the
pool's token to every entry. The round-209
suppressions apply unchanged: pull repayment in
the loan function, a shared reentrancy guard, and
access control on deposit or loan.

## Measured impact (round 209)

- Corpus: `dvd-side-entrance` caught at
  `SideEntranceLenderPool.sol:40`, the repayment guard.
  Recall 39/39 → 40/40 (100%, 0 missed), no-detector
  6 → 5, unknown 0.
- FP sweep (round-201 bundle definition): 118 files,
  59 detectors, 6,962 invocations, 11 findings —
  identical finding_id set to the pre-change baseline;
  the new detector adds zero findings on the
  audited-clean sweep. Aave, the sweep's flash lender,
  verifies repayment by pulling from the receiver, so
  the pull-repayment suppression is what keeps it
  silent, as the gap plan predicted.
- Controls pinned silent: balance check without a
  crediting deposit, deposit ledger without a
  balance-verified loan, pull repayment, shared
  reentrancy guard, access-controlled deposit,
  access-controlled loan, no withdraw path, guard
  before the callback, strict-equality guard, and the
  five remaining F-04 corpus files.

## Measured impact (round 210, ERC20 analogue)

- Corpus unchanged: recall 40/40 (100%, 0 missed),
  no-detector 5, unknown 0; the ETH side-entrance
  catch is pinned by the round-209 tests, which
  still pass unchanged.
- FP sweep (round-201 bundle definition): 118 files,
  59 detectors, 6,962 invocations, 11 findings —
  identical finding_id set to the pre-change
  baseline; the ERC20 form adds zero findings on the
  audited-clean sweep.
- ERC20 controls pinned silent: balance check
  without a crediting deposit, deposit ledger
  without a balance-verified loan, pull repayment,
  a different token in deposit/withdraw or in
  withdraw alone, share accounting (share mint and
  computed share credit), shared reentrancy guard
  (loan-only guard still flags), access-controlled
  deposit or loan, no withdraw path, guard before
  the callback, and a loan with no borrower
  callback. Pinned flagging: the plain shape,
  require form with fee, one-hop helper deposit,
  `safeTransfer` forms, cast token, parameter token
  binding, and measured-delta credit.

## Not modeled

- Loan logic in an internal helper behind an entry
  wrapper; a deposit credit more than one internal
  hop from the payable entry; a withdraw that pays
  out through an internal helper.
- A state-bool lock checked in the deposit instead of
  a shared reentrancy modifier, a pause, or a deposit
  cap that is zero during loans — a pool protected
  that way is still flagged, and the finding text says
  to verify out of band.
- A balance guard whose snapshot is stored in state
  rather than a local.
- ERC20 token expressions that are neither a state
  variable, a cast of one, a local alias, nor a
  parameter (for example `config.token`), and a
  per-token claimable mapping
  (`mapping(address => mapping(address => uint))`).

A finding is a candidate for manual review — the same
posture as every detector in this repo: a precise,
evidence-backed signal, not a verdict.
