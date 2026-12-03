// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// SYNTHETIC file: minimal reproduction of the single-source oracle
// pattern (CWE-829). NOT a real contract's source. Pattern source in
// the real world: protocols that value a mint, borrow, or payout off
// one Chainlink feed's latestAnswer() (or one DEX pool's spot price)
// with no TWAP, median, or staleness check — the canonical case is
// the October 2020 Harvest Finance attack, where a single Curve pool
// price was moved by flash loan and the protocol valued deposits off
// the moved price. The detector flags a price call (latestAnswer /
// getReserves / getAmountsOut / ...) whose result is used in
// arithmetic in the same function with no TWAP, median, or staleness
// protection in that function.
interface IPriceFeed {
    function latestAnswer() external view returns (int256);
}

contract OracleVault {
    IPriceFeed public feed;

    function collateralValue(uint256 collateral) external view returns (int256) {
        int256 answer = feed.latestAnswer();
        int256 value = answer * int256(collateral);
        return value;
    }
}
