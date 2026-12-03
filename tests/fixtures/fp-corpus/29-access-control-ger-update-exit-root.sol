// FP-corpus pattern 29 (Agglayer r180): access-control flag
// where the guard is an if/else-if/else sender check against
// two immutable addresses. Only the bridge and the rollup
// manager can reach the state write; any other caller hits
// the final else and reverts. The round-181 branch-chain guard
// recognizes this shape (including the two leading inert
// variable declarations the real code carries before the
// chain — see `docs/solidity-value-flow-v1.md` for the
// correction history: the first fixture omitted them, and the
// first guard required the chain to be the first statement,
// so the real `updateExitRoot` stayed flagged until the guard
// learned to skip leading declarations without an
// initializer). The real-world shape is
// AgglayerGER.updateExitRoot (round 180).
// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

contract AgglayerGER {
    address public bridgeAddress;
    address public rollupManager;
    bytes32 public lastExitRoot;

    function updateExitRoot(bytes32 newExitRoot) external {
        bytes32 cacheLastRollupExitRoot;
        bytes32 cacheLastMainnetExitRoot;

        if (msg.sender == bridgeAddress) {
            lastExitRoot = newExitRoot;
        } else if (msg.sender == rollupManager) {
            lastExitRoot = newExitRoot;
        } else {
            revert("OnlyAllowedContracts");
        }
    }
}
