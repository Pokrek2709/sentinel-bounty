// FP-corpus pattern 30 (Agglayer r180): access-control flag
// where the guard is a registry lookup — the caller must be a
// registered rollup (`rollupAddressToID[msg.sender] != 0`),
// and the state written belongs to that rollup only. The
// detector recognizes modifier / require / if-revert sender
// checks, not a mapping lookup whose result gates the rest of
// the function, so the pattern still flags. Known limitation:
// recognizing a lookup-gated function would need value-flow
// analysis (the looked-up value both gates entry and keys the
// writes) — that is the round-181 value-flow design, not a
// guard-shape rule. The real-world shape is
// AgglayerManager.onSequenceBatches (round 180).
// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

contract AgglayerManager {
    mapping(address => uint32) public rollupAddressToID;
    mapping(uint32 => uint256) public lastBatchSequenced;

    function onSequenceBatches(bytes calldata batches) external {
        uint32 rollupID = rollupAddressToID[msg.sender];
        if (rollupID == 0) revert("SenderMustBeRollup");
        lastBatchSequenced[rollupID] = batches.length;
    }
}
