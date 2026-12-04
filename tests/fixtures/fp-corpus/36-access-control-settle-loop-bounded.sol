// SPDX-License-Identifier: MIT
// FP corpus r188, pattern 36 — LidoLendERC4626.settle
// (LidoLendERC4626.sol:248). Detector:
// solidity-access-control. Minimal reproduction of the
// loop-bounded settlement decrement: the caller can move
// the managed supply by at most the conversion of their
// own balance-limited shares, and those shares are burned
// from the owner. FP reason (r145 audit doc): the
// subtrahend `settlingSupplyShares - remainingSupplyShares`
// is bounded by the budget, which is a conversion of the
// caller's own balance-checked shares.
// Verdict: suppressed (round-188 V7 loop-bounded narrowing).
pragma solidity 0.8.36;

contract LidoLendERC4626 {
    uint256 internal _managedSupplyShares;
    mapping(address => uint256) public balances;

    function balanceOf(address a) public view returns (uint256) { return balances[a]; }
    function _toShares(uint256 s) internal view returns (uint256) { return s * 2; }
    function _nextCut(uint256 r) internal pure returns (uint256) { return r / 2; }

    function settle(uint256 shares, address owner) external {
        if (shares > balanceOf(owner)) revert();
        uint256 budget = _toShares(shares);
        uint256 remaining = budget;
        for (uint256 i = 0; i < 10 && remaining != 0; ++i) {
            uint256 cut = _nextCut(remaining);
            if (cut == 0) break;
            remaining -= cut;
        }
        uint256 settled = budget - remaining;
        _managedSupplyShares -= settled;
        address caller = _msgSender();
        if (caller != owner) _spendAllowance(owner, caller, settled);
        _burn(owner, settled);
    }
}
