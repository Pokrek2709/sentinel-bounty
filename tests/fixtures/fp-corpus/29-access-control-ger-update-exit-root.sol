// FP-corpus pattern 29 (Agglayer r180): access-control flag
// where the guard is an if/else-if/else sender check against
// two immutable addresses. Only the bridge and the rollup
// manager can reach the state write; any other caller hits
// the final else and reverts. The detector recognizes only
// `require(msg.sender == ...)` / a single if-revert shape, not
// a two-branch if/else-if/else chain, so the pattern still
// flags. Known limitation: recognizing an if/else chain whose
// every non-reverting branch is sender-gated would need
// branch-level guard analysis the detector does not do. The
// real-world shape is AgglayerGER.updateExitRoot (round 180).
// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

contract AgglayerGER {
    address public bridgeAddress;
    address public rollupManager;
    bytes32 public lastExitRoot;

    function updateExitRoot(bytes32 newExitRoot) external {
        if (msg.sender == bridgeAddress) {
            lastExitRoot = newExitRoot;
        } else if (msg.sender == rollupManager) {
            lastExitRoot = newExitRoot;
        } else {
            revert("OnlyAllowedContracts");
        }
    }
}
