// SPDX-License-Identifier: MIT
// FP corpus r178, pattern 25 — Coinbase StandardBridge.bridgeERC20
// (StandardBridge.sol:194, op-contracts/v9.0.0). Detector:
// solidity-access-control. Minimal reproduction of the onlyEOA-guarded
// caller-funded deposit: bridgeERC20 carries onlyEOA (defined
// StandardBridge.sol:105-108 as require(EOA.isSenderEOA())), and
// EOA.isSenderEOA() is true iff msg.sender == tx.origin (or the sender
// is an EIP-7702 delegated EOA). FP reason (r178 audit doc): caller-funded
// deposit — tokens are pulled from msg.sender, so no other party's funds
// move. Verdict: suppressed (round-178 onlyEOA guard in sol-guards.js).
// The sibling bridgeERC20To carries NO onlyEOA and stays flagged; it has
// no fixture here because no detector change covers it. Simplification vs
// the real code: the _initiateBridgeERC20 hop is inlined as a direct
// balances write keyed by a parameter (not msg.sender, so the R2
// self-keyed rule cannot interfere — onlyEOA alone suppresses this).
contract StandardBridge {
    mapping(address => uint256) public balances;

    function bridgeERC20(address token, address to, uint256 amount) external onlyEOA {
        balances[to] += amount;
    }
}
