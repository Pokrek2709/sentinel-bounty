// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// SYNTHETIC file: minimal reproduction of the unchecked low-level call
// pattern (SWC-104 / CWE-252). NOT a real contract's source. Pattern
// source in the real world: contracts that forward ETH with a bare
// `.call` and discard the returned bool, so a failed transfer is
// silently treated as success while the contract records the funds as
// moved (cf. SWC Registry SWC-104, "Unchecked Call Return Value").
// The detector flags a `.call` / `.delegatecall` / `.staticcall` /
// `.send` whose return value is never checked in the same body.

contract UncheckedCallVault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        payable(msg.sender).call{value: amount}("");
        balances[msg.sender] -= amount;
    }
}
