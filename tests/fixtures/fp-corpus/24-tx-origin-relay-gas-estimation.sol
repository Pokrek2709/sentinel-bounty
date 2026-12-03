// SPDX-License-Identifier: MIT
// FP corpus r178, pattern 24 — Coinbase CrossDomainMessenger.relayMessage
// (CrossDomainMessenger.sol:277, :303, op-contracts/v9.0.0). Detector:
// solidity-tx-origin. Minimal reproduction of BOTH revert-only
// gas-estimation branches in one function: the gas-check branch
// (`if (tx.origin == ESTIMATION_ADDRESS) revert(...)` after marking the
// message failed) and the failure-path branch (same shape in the `else`).
// FP reason (r178 audit doc): revert-only gas-estimation signal, grants
// no privilege. Verdict: suppressed (round-178 revert-only deny-list
// narrowing in solidity-tx-origin.js). Pre-fix this fixture yielded 2
// findings, one per branch. Simplification vs the real code: the
// gas-check conjunct (`!hasMinGas(...) ||`) and the SafeCall plumbing are
// dropped; each branch keeps the exact `if (tx.origin ==
// ESTIMATION_ADDRESS) { revert(...); }` shape with no else.
contract CrossDomainMessenger {
    address public constant ESTIMATION_ADDRESS = address(0x0000000000000000000000000000000000000001);
    address public xDomainMsgSender;
    mapping(bytes32 => bool) public failedMessages;

    function relayMessage(bytes32 versionedHash, bool success) external payable {
        if (xDomainMsgSender != address(0)) {
            failedMessages[versionedHash] = true;
            if (tx.origin == ESTIMATION_ADDRESS) {
                revert("failed to relay message");
            }
            return;
        }
        if (!success) {
            failedMessages[versionedHash] = true;
            if (tx.origin == ESTIMATION_ADDRESS) {
                revert("failed to relay message");
            }
        }
    }
}
