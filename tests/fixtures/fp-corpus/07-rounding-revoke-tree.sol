// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 07 — Merkl Distributor._revokeTree rounding
// Source: docs/merkl-distribution-creator-deep-pass-r129.md §4;
// Distributor.sol:490-501. Detector: solidity-rounding.
// Minimal reproduction: `(uint48(block.timestamp) / epochDuration) *
// epochDuration` used ONLY as an argument to an event emission.
// FP reason (doc §4): the division floors to the epoch boundary —
// intentional — and the value is used only in the `TreeUpdated` event
// ("Last hour"); no funds move on it.
contract Distributor {
    uint256 public endOfDisputePeriod;

    event TreeUpdated(bytes32 merkleRoot, string ipfsHash, uint256 endOfPeriod);

    function _revokeTree() internal {
        endOfDisputePeriod = 0;
        uint32 epochDuration = 3600;
        emit TreeUpdated(
            bytes32(0),
            "",
            (uint48(block.timestamp) / epochDuration) * (epochDuration) // Last hour
        );
    }

    function revokeTree() external {
        _revokeTree();
    }
}
