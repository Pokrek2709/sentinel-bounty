// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 02 — Merkl DistributionCreator.acceptConditions
// Source: docs/merkl-distribution-creator-deep-pass-r129.md §1;
// DistributionCreator.sol:231. Detector: solidity-access-control.
// Minimal reproduction: a public function that writes only the caller's
// own mapping slot. FP reason (doc §1): `acceptConditions` is public by
// design and self-service only — it writes `userSignatures[msg.sender]`,
// the caller's own slot, no other address's state, no funds; no
// privilege is gained.
contract DistributionCreator {
    mapping(address => bytes32) public userSignatures;
    bytes32 public messageHash;

    event ConditionsAccepted(address user, bytes32 messageHash);

    function acceptConditions() external {
        userSignatures[msg.sender] = messageHash;
        emit ConditionsAccepted(msg.sender, messageHash);
    }
}
