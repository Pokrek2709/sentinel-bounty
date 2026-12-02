// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 13 — Symbiotic VaultV2.accrueInterest
// Source: docs/symbiotic-core-v2-audit-r134.md §1;
// VaultV2.sol:244. Detector: solidity-access-control.
// Minimal reproduction: a public accounting function that mints fee
// shares only to FIXED receivers and updates `lastUpdate`. FP reason
// (doc §1): a caller cannot direct any mint to themselves; triggering
// it early only accrues fees that are owed anyway — permissionless
// accounting by design.
contract VaultV2 {
    address public managementFeeReceiver;
    address public performanceFeeReceiver;
    address public lastProtocolFeeReceiver;
    uint48 public lastUpdate;
    uint256 internal _totalAssets;

    event AccrueInterest(uint256 totalAssets, uint256 managementFeeShares, uint256 performanceFeeShares, uint256 protocolFeeShares);

    function accrueInterest()
        public
        returns (uint256 managementFeeShares, uint256 performanceFeeShares, uint256 protocolFeeShares)
    {
        (_totalAssets, managementFeeShares, performanceFeeShares, protocolFeeShares) = getAccrueInterest();
        if (managementFeeShares > 0) {
            _mint(managementFeeReceiver, managementFeeShares);
        }
        if (performanceFeeShares > 0) {
            _mint(performanceFeeReceiver, performanceFeeShares);
        }
        if (protocolFeeShares > 0) {
            _mint(lastProtocolFeeReceiver, protocolFeeShares);
        }
        lastUpdate = uint48(block.timestamp);
        _updateProtocolFee();
        emit AccrueInterest(_totalAssets, managementFeeShares, performanceFeeShares, protocolFeeShares);
    }

    function getAccrueInterest() internal view returns (uint256, uint256, uint256, uint256) {
        return (0, 0, 0, 0);
    }

    function _mint(address to, uint256 amount) internal {}

    function _updateProtocolFee() internal {}
}
