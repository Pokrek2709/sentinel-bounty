// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// SYNTHETIC file: minimal reproduction of the unchecked ERC20 transfer
// pattern (SWC-104 / CWE-252). NOT a real contract's source. Pattern
// source in the real world: contracts that pay out with a bare
// `token.transfer(...)` and discard the returned bool — many ERC20
// implementations return false on failure instead of reverting, so a
// failed payout is silently treated as success while the contract
// records the tokens as paid (cf. SWC Registry SWC-104, "Unchecked
// Call Return Value"). The detector flags an ERC20 `transfer` (2+
// args) / `transferFrom` (3+ args) whose return value is never checked
// in the same body.

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract UncheckedErc20Payer {
    IERC20 public token;
    mapping(address => uint256) public paid;

    constructor(address _token) {
        token = IERC20(_token);
    }

    function pay(address to, uint256 amount) external {
        token.transfer(to, amount);
        paid[to] += amount;
    }
}
