// SPDX-License-Identifier: MIT
// FP corpus r181, pattern 32 — Coinbase StandardBridge.bridgeERC20To
// (StandardBridge.sol:217, op-contracts/v9.0.0). Detector:
// solidity-access-control. Minimal reproduction of the
// cross-function self-funded deposit: the entry forwards
// msg.sender as _from to _initiateBridgeERC20, which pulls
// (safeTransferFrom(_from, address(this), ...)) or burns
// (burn(_from, ...)) from _from before the deposits write,
// in the same branch. FP reason (r178 audit doc):
// caller-funded deposit — no other party's funds move.
// Verdict: suppressed (round-181 R7-cross narrowing).
contract StandardBridge {
    mapping(address => uint256) public deposits;

    function bridgeERC20To(address token, address to, uint256 amount) external {
        _initiateBridgeERC20(token, msg.sender, to, amount);
    }

    function _initiateBridgeERC20(address token, address from, address to, uint256 amount) internal {
        if (isMintable(token)) {
            burn(from, amount);
        } else {
            IERC20(token).safeTransferFrom(from, address(this), amount);
            deposits[token] = deposits[token] + amount;
        }
    }

    function isMintable(address t) internal returns (bool) { return false; }
    function burn(address a, uint256 v) internal {}
}

interface IERC20 {
    function safeTransferFrom(address from, address to, uint256 amount) external;
}
