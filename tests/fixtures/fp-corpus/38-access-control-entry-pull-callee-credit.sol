// SPDX-License-Identifier: MIT
// FP corpus r188, pattern 38 — pull in the entry, write
// in the callee. Detector: solidity-access-control.
// Minimal reproduction of the deferred r181 item: the
// entry pulls payment from the caller into address(this)
// and then calls a callee that credits the pulled amount
// to the recipient's slot. No live instance in the
// 118-file FP sweep; the fixture pins the rule. FP
// reason: caller-funded credit — the credited amount is
// the amount the caller paid in, so no other party's
// funds move.
// Verdict: suppressed (round-188 R7-entry narrowing).
contract Vault {
    address public token;
    mapping(address => uint256) public shares;

    function deposit(address onBehalf, uint256 amount) external {
        token.safeTransferFrom(msg.sender, address(this), amount);
        _credit(onBehalf, amount);
    }

    function _credit(address who, uint256 amount) internal {
        shares[who] += amount;
    }
}
