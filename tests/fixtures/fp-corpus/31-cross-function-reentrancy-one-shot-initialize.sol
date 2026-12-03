// FP-corpus pattern 31 (Agglayer r180): cross-function
// reentrancy flag where the writer is a one-shot initializer.
// initialize() can set gasToken only during setup
// (reinitializer-style version-flag check: the second call
// reverts), so after deployment no re-entrant call can change
// the value claimAsset reads after its external call. The
// detector models "another function writes this state var"
// without asking whether that writer can still run, so the
// pattern still flags. Known limitation: excusing one-shot
// writers would need the cross-function detector to reuse the
// unprotected-initializer detector's one-shot reasoning
// (initializer/reinitializer modifier, one-shot flag) — a
// cross-detector design for a later round, not a guard-shape
// rule. The real-world shape is AgglayerBridge.claimAsset /
// claimMessage reading WETHToken / gasTokenAddress /
// gasTokenNetwork / networkID (round 180).
// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

contract Bridge {
    address public gasToken;
    uint256 private initializerVersion;

    function initialize(address gasToken_) external {
        if (initializerVersion != 0) revert("InvalidInitialize");
        gasToken = gasToken_;
        initializerVersion = 2;
    }

    function claimAsset(address payable to, uint256 amount) external {
        to.transfer(amount);
        address gt = gasToken;
        require(gt != address(0));
    }
}
