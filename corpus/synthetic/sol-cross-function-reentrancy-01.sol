// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// SYNTHETIC file: minimal reproduction of the cross-function reentrancy
// pattern (CWE-841). NOT a real contract's source. Pattern source in
// the real world: a vault whose settle() performs an external call and
// then reads shared state, while a different externally-callable
// function can rewrite that state mid-call — the single-function
// checks-effects-interactions view stays silent because settle() itself
// never writes the shared variable after the call (cf. CWE-841,
// "Improper Enforcement of Behavioral Workflow"; SWC-107,
// "Reentrancy"). The detector flags a post-call read of a state
// variable that another public/external function of the same contract
// writes.

contract CrossFunctionVault {
    mapping(address => uint256) public pending;

    function fund(address user, uint256 amount) external {
        pending[user] += amount;
    }

    function settle() external returns (uint256) {
        uint256 amount = pending[msg.sender];
        require(amount > 0, "nothing pending");
        payable(msg.sender).transfer(amount);
        uint256 leftover = pending[msg.sender];
        return leftover;
    }

    function adjust(address user, uint256 amount) external {
        pending[user] = amount;
    }
}
