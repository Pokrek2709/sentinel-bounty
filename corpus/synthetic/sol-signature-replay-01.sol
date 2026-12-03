// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// SYNTHETIC file: minimal reproduction of the signature-replay pattern
// (SWC-121 / CWE-294). NOT a real contract's source. Pattern source in
// the real world: contracts that authorize an action from an off-chain
// signature verified with ecrecover where the signed message carries no
// nonce, no deadline, and no EIP-712 domain separator — so a signature
// observed once on-chain or in the mempool can be replayed by anyone,
// any number of times (cf. SWC Registry SWC-121, "Missing Protection
// against Signature Replay Attacks"). The detector flags a compared
// ecrecover call in a body with none of those three defenses.

contract SignatureReplayVault {
    address public signer;
    mapping(address => uint256) public claimed;

    constructor(address _signer) {
        signer = _signer;
    }

    function claim(uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 hash = keccak256(abi.encodePacked(msg.sender, amount));
        address recovered = ecrecover(hash, v, r, s);
        require(recovered == signer, "bad signature");
        claimed[msg.sender] += amount;
        payable(msg.sender).transfer(amount);
    }
}
