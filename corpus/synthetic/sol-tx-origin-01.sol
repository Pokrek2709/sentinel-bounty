// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// SYNTHETIC file: minimal reproduction of the authorization-through-
// tx.origin pattern (CWE-862, SWC-115). NOT a real contract's source.
// Pattern source in the real world: the OpenZeppelin Ethernaut
// "Telephone" level, where the owner check reads tx.origin instead
// of msg.sender — any contract the owner is tricked into calling
// passes the check on the owner's behalf. The detector flags a
// `==` / `!=` comparison whose subtree contains a `tx.origin`
// member expression.
contract TxOriginVault {
    address public owner;

    function withdraw(uint256 amount) external {
        require(tx.origin == owner, "only owner");
        payable(tx.origin).transfer(amount);
    }
}
