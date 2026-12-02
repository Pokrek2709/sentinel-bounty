// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 05 — Merkl Distributor.initialize
// Source: docs/merkl-distribution-creator-deep-pass-r129.md §3;
// Distributor.sol:177. Detector: solidity-access-control.
// Minimal reproduction: an `external initializer` function that writes
// state with no role modifier. FP reason (doc §3): `initialize` is
// `external initializer` with a zero-address check; the deployed proxy
// is already initialized.
contract Distributor {
    address public accessControlManager;

    function initialize(address _accessControlManager) external initializer {
        if (_accessControlManager == address(0)) revert ZeroAddress();
        accessControlManager = _accessControlManager;
    }
}
