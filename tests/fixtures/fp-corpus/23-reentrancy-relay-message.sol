// SPDX-License-Identifier: MIT
// FP corpus r178, pattern 23 — Coinbase CrossDomainMessenger.relayMessage
// (CrossDomainMessenger.sol:209-306, op-contracts/v9.0.0). Detector:
// solidity-reentrancy. Minimal reproduction of the guard-set-before-call
// shape: xDomainMsgSender is written BEFORE the external call (:284),
// checked before the call (:263-266), and reset after it (:286) — yet the
// detector flags the call-then-write (reset at :286, then
// successfulMessages / failedMessages in the branches). FP reason (r178
// audit doc): a nested relay hits the `!= DEFAULT_L2_SENDER` branch and
// is marked failed, never executed; success asserts `!successfulMessages`
// before setting. The narrowing was NOT built in round 178: the strict
// rule (every post-call write to a guard-set-and-checked variable) fails
// here — successfulMessages / failedMessages are read but never written
// before the call — a per-finding variant would hide the branch writes
// paired with the same call site, and a dominance variant needs value
// reasoning the detector does not do (_sender != DEFAULT_L2_SENDER is
// unprovable syntactically). See docs/detection-solidity-reentrancy-v1.md
// (round 178 limitation). Simplification vs the real code: the gas-check
// conjunct (`!hasMinGas(...) ||`) is dropped; the guard check stands alone.
contract CrossDomainMessenger {
    address public xDomainMsgSender;
    address public constant DEFAULT_L2_SENDER = address(0x000000000000000000000000000000000000dEaD);
    mapping(bytes32 => bool) public successfulMessages;
    mapping(bytes32 => bool) public failedMessages;

    function relayMessage(bytes32 versionedHash, address sender, address target, uint256 value, bytes memory message) external payable {
        require(successfulMessages[versionedHash] == false, "already relayed");
        if (xDomainMsgSender != DEFAULT_L2_SENDER) {
            failedMessages[versionedHash] = true;
            return;
        }
        xDomainMsgSender = sender;
        bool success = target.call{value: value}(message);
        xDomainMsgSender = DEFAULT_L2_SENDER;
        if (success) {
            successfulMessages[versionedHash] = true;
        } else {
            failedMessages[versionedHash] = true;
        }
    }
}
