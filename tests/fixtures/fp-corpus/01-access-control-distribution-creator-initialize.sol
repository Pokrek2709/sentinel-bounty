// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 01 — Merkl DistributionCreator.initialize
// Source: docs/merkl-distribution-creator-deep-pass-r129.md §1;
// DistributionCreator.sol:180. Detector: solidity-access-control.
// Minimal reproduction: an `external initializer` function that writes
// state with no role modifier. FP reason (doc §1): the deployed proxy
// is already initialized so the `initializer` modifier cannot fire
// again, and the implementation contract's `constructor() initializer {}`
// blocks direct initialization; front-running the initialization is a
// deployment-process concern, not an exploitable state of the deployed
// instance.
contract DistributionCreator {
    address public distributor;
    address public accessControlManager;
    uint256 public defaultFees;
    uint256 internal constant BASE_9 = 1000000000;

    function initialize(address _accessControlManager, address _distributor, uint256 _fees) external initializer {
        if (_accessControlManager == address(0) || _distributor == address(0)) revert ZeroAddress();
        if (_fees >= BASE_9) revert InvalidParam();
        distributor = _distributor;
        accessControlManager = _accessControlManager;
        defaultFees = _fees;
    }
}
