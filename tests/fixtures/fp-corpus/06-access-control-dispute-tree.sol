// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 06 — Merkl Distributor.disputeTree
// Source: docs/merkl-distribution-creator-deep-pass-r129.md §3;
// Distributor.sol:283. Detector: solidity-access-control.
// Minimal reproduction: a permissionless-by-design function that writes
// the caller into the `disputer` slot only after pulling collateral
// from the caller. FP reason (doc §3): `disputeTree` requires the
// caller to post `disputeAmount` of `disputeToken` as collateral
// (`safeTransferFrom` before the `disputer` write; a re-entrant token
// would make the caller pay the collateral twice, not steal anything);
// the NatSpec documents the mechanism and the DoS consideration.
contract Distributor {
    address public disputer;
    address public disputeToken;
    uint256 public disputeAmount;
    uint256 public endOfDisputePeriod;

    event Disputed(string reason);

    function disputeTree(string memory reason) external {
        if (disputer != address(0)) revert UnresolvedDispute();
        if (block.timestamp >= endOfDisputePeriod) revert InvalidDispute();
        IERC20(disputeToken).safeTransferFrom(msg.sender, address(this), disputeAmount);
        disputer = msg.sender;
        emit Disputed(reason);
    }
}
