// Fixture for tests/measure-recall.test.js: `withdraw` is
// clean (checks-effects-interactions), but `payout` in the
// same file is a call-then-write. The label names `withdraw`,
// so the finding on `payout` matches no label: the label is
// missed with reason wrong-function, and the `payout` finding
// counts as unknown — not a false positive.
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "call failed");
    }

    function payout(address to, uint256 amount) external {
        (bool ok, ) = payable(to).call{value: amount}("");
        require(ok, "call failed");
        balances[to] -= amount;
    }
}
