// SPDX-License-Identifier: MIT
// FP corpus r188, pattern 37 — fund call to a
// sender-bound parameter. Detector:
// solidity-access-control. Minimal reproduction of the
// deferred r181 item: a fund call paying an amount that
// is protocol-derived (a stored total) to a parameter
// bound to msg.sender at the call site that reached the
// callee. No live instance in the 118-file FP sweep;
// the fixture pins the rule. FP reason: the recipient
// denotes the caller by construction, and the amount is
// computed by the protocol, never caller-chosen.
// Verdict: suppressed (round-188 V8 sender-bound narrowing).
contract Vault {
    address public token;
    uint256 public owed;

    function pay() external {
        _pay(msg.sender);
    }

    function _pay(address to) internal {
        token.transfer(to, owed);
    }
}
