// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// SYNTHETIC file: minimal reproduction of the divide-before-multiply
// rounding pattern (CWE-682). NOT a real contract's source. Pattern
// source in the real world: vault / staking contracts that compute a
// share price or reward as `amount / totalShares * price` — Solidity
// integer division truncates toward zero, so dividing first throws
// away the remainder before the multiplication can use it and the
// result is systematically smaller than the exact value (cf. the
// well-known ERC-4626 / vault share-price rounding discussions and
// the detector's documented safe shape, multiply-first divide-last).
// The detector flags a `*` whose left or right operand is directly
// a `/` expression.
contract RoundingVault {
    uint256 public totalShares;
    uint256 public sharePrice;

    function claimRewards(uint256 amount) external view returns (uint256) {
        uint256 reward = amount / totalShares * sharePrice;
        return reward;
    }
}
