// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 18 — Symbiotic LiquidLaneAdapter.setReceiver
// Source: docs/symbiotic-core-v2-audit-r134.md §6;
// LiquidLaneAdapter.sol:155. Detector: solidity-access-control.
// Minimal reproduction: a public function writing only the caller's own
// mapping slot. FP reason (doc §6): it sets
// `receiver[msg.sender] = newReceiver` — only the caller's own mapping
// slot; self-service by design (section header `PUBLIC FUNCTIONS
// (PERMISSIONLESS)`).
contract LiquidLaneAdapter {
    mapping(address => address) public receiver;

    event SetReceiver(address caller, address newReceiver);

    function setReceiver(address newReceiver) public {
        if (newReceiver == address(0)) revert InvalidReceiver();
        receiver[msg.sender] = newReceiver;
        emit SetReceiver(msg.sender, newReceiver);
    }
}
