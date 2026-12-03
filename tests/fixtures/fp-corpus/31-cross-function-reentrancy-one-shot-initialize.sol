// FP-corpus pattern 31 (Agglayer r180): cross-function
// reentrancy flag where the writer is a one-shot initializer.
// initialize() can set gasToken only during setup
// (reinitializer(2) modifier, plus a manual version-flag
// check: the second call reverts), so after deployment no
// re-entrant call can change the value claimAsset reads
// after its external call. The detector excuses a writer
// carrying the initializer / reinitializer modifier
// (round 181). The manual version-flag check alone,
// without the modifier, is NOT excused — a future
// extension could reuse the unprotected-initializer
// detector's one-shot-flag reasoning for it. The
// real-world shape is AgglayerBridge.claimAsset /
// claimMessage reading WETHToken / gasTokenAddress /
// gasTokenNetwork / networkID (round 180).
// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

contract Bridge {
    address public gasToken;
    uint256 private initializerVersion;

    function initialize(address gasToken_) external reinitializer(2) {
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
