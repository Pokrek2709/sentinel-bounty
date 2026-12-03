// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 12 — Ethena StakedUSDeV2.cooldownShares
// Source: docs/ethena-usde-audit-r138.md §4;
// StakedUSDeV2.sol:111. Detector: solidity-access-control.
// Minimal reproduction: same shape as pattern 11, with the
// `maxRedeem(owner)` bound check instead of `maxWithdraw(owner)`.
// FP reason (doc §4): same as pattern 11 — allowance-gated via the
// inherited ERC4626 `_withdraw`; the cooldown bookkeeping only follows
// a withdrawal the caller is authorized for.
// NOTE (round 175): `_withdraw` is deliberately NOT defined here,
// for the same reason as pattern 11 — it is inherited from
// OpenZeppelin ERC4626, outside the file, and the R9a gate treats
// the unseen call as the OZ allowance gate.
contract StakedUSDeV2 {
    struct UserCooldown {
        uint104 cooldownEnd;
        uint256 underlyingAmount;
    }

    mapping(address => UserCooldown) public cooldowns;
    uint24 public cooldownDuration;
    address public silo;

    modifier ensureCooldownOn() {
        if (cooldownDuration == 0) revert OperationNotAllowed();
        _;
    }

    function cooldownShares(uint256 shares, address owner) external ensureCooldownOn returns (uint256) {
        if (shares > maxRedeem(owner)) revert ExcessiveRedeemAmount();
        uint256 assets = previewRedeem(shares);
        cooldowns[owner].cooldownEnd = uint104(block.timestamp) + cooldownDuration;
        cooldowns[owner].underlyingAmount += assets;
        _withdraw(msg.sender, silo, owner, assets, shares);
        return assets;
    }

    function maxRedeem(address owner) internal view returns (uint256) {
        return 0;
    }

    function previewRedeem(uint256 shares) internal view returns (uint256) {
        return shares;
    }
}
