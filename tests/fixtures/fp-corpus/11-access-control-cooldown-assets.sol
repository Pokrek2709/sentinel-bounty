// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 11 — Ethena StakedUSDeV2.cooldownAssets
// Source: docs/ethena-usde-audit-r138.md §3;
// StakedUSDeV2.sol:95. Detector: solidity-access-control.
// Minimal reproduction: a public cooldown function writing
// `cooldowns[owner]` for an arbitrary `owner` parameter and calling the
// inherited ERC4626 `_withdraw`. The `ensureCooldownOn` modifier is
// reproduced faithfully: it is a lifecycle check
// (`cooldownDuration == 0` reverts), not an authorization guard. The
// inherited ERC4626 allowance logic is NOT reproduced — it lives in
// OpenZeppelin, outside this file — which is exactly the gap the
// detector cannot model. FP reason (doc §3): the authorization is the
// ERC20 allowance, which the detector does not model — OpenZeppelin
// ERC4626 `_withdraw` spends the owner's allowance when caller !=
// owner, and the NatSpec states it ("owner must allowed caller to
// perform this action"); a caller without an allowance reverts.
// NOTE (round 175): `_withdraw` is deliberately NOT defined here.
// In the real file it is inherited from OpenZeppelin ERC4626,
// outside the file, and the R9a gate treats the unseen call as the
// OZ allowance gate. An earlier version of this fixture stubbed
// `_withdraw` as an empty in-file function, which misrepresented the
// real code — an empty in-file `_withdraw` enforces nothing, and the
// detector correctly refuses to treat a visible definition as a gate
// (see the unit test "a _withdraw defined in-contract without a
// super call is not a gate").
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

    function cooldownAssets(uint256 assets, address owner) external ensureCooldownOn returns (uint256) {
        if (assets > maxWithdraw(owner)) revert ExcessiveWithdrawAmount();
        uint256 shares = previewWithdraw(assets);
        cooldowns[owner].cooldownEnd = uint104(block.timestamp) + cooldownDuration;
        cooldowns[owner].underlyingAmount += assets;
        _withdraw(msg.sender, silo, owner, assets, shares);
        return shares;
    }

    function maxWithdraw(address owner) internal view returns (uint256) {
        return 0;
    }

    function previewWithdraw(uint256 assets) internal view returns (uint256) {
        return assets;
    }
}
