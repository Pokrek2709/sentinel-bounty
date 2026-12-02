// Fixture for tests/measure-recall.test.js: `withdraw`
// follows checks-effects-interactions (state written before
// the external call), so the solidity-reentrancy detector
// stays silent. Expected verdict: missed, reason no-finding.
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "call failed");
    }
}
