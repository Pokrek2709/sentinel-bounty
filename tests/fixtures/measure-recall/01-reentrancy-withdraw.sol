// Fixture for tests/measure-recall.test.js: a classic
// call-then-write in `withdraw`. The solidity-reentrancy
// detector flags it, and the finding names `withdraw`.
// Expected verdict: caught.
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "call failed");
        balances[msg.sender] -= amount;
    }
}
