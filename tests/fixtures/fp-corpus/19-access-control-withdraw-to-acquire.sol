// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 19 — Symbiotic LiquidLaneAdapter.withdrawToAcquire
// Source: docs/symbiotic-core-v2-audit-r134.md §7;
// LiquidLaneAdapter.sol:290. Detector: solidity-access-control.
// Minimal reproduction: a public function that decrements the caller's
// own deposited balance and transfers the vault asset to the caller.
// FP reason (doc §7): it decrements
// `acquireBalance[tokenToRedeem][msg.sender]` and transfers the vault
// asset to `msg.sender`; the balance is credited only in
// `depositToAcquire`, which requires the caller to be the owner or the
// market maker and pulls the funds from the caller — a caller can only
// ever withdraw their own deposited balance, to themselves.
contract LiquidLaneAdapter {
    mapping(address => mapping(address => uint256)) public acquireBalance;
    address public vault;

    event WithdrawToAcquire(address caller, address tokenToRedeem, uint256 amount);

    function withdrawToAcquire(address tokenToRedeem, uint256 amount) public {
        acquireBalance[tokenToRedeem][msg.sender] -= amount;
        IERC20(IERC4626(vault).asset()).safeTransfer(msg.sender, amount);
        emit WithdrawToAcquire(msg.sender, tokenToRedeem, amount);
    }
}
