// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 20 — Symbiotic ThreeFAdapter.onRequestConsumed
// Source: docs/symbiotic-core-v2-audit-r134.md §8;
// ThreeFAdapter.sol:130. Detector: solidity-access-control.
// Minimal reproduction: a public function with NO role modifier whose
// access control is inline, in forms the detector does not model: a
// whitelist check written as a `!=` comparison against an enum value
// (`isWhitelisted(msg.sender) != Whitelisted`), a per-caller
// request-existence check (`requestIndex[msg.sender] > 0`), min/max
// bounds, and an asset-equality check against the caller's own request
// contract. The `mulDiv` yield check of the real function is simplified
// to a plain `*` / `/` expression (same bounds-check shape, no
// divide-before-multiply site); the allocation/approval block is
// omitted (it does not change the flagged shape). FP reason (doc §8):
// the caller must be whitelisted, the caller's request contract must
// hold the vault's asset, the request must be new, and the amounts must
// sit inside the min/max bounds — only a whitelisted 3F request
// contract can register.
contract ThreeFAdapter {
    address public vault;
    address public requestWhitelist;
    uint256 public minAssetsPerRequest;
    uint256 public maxAssetsPerRequest;
    uint256 public minYieldPerRequest;
    uint256 public constant MAX_REQUESTS = 100;
    uint256 public constant YIELD_PRECISION = 1000000000000000000;

    address[] public requests;
    mapping(address => uint256) public requestIndex;
    mapping(address => uint256) public pendingAssets;

    event OnRequestConsumed(address caller, uint256 principalAssets, uint256 yieldAssets);

    function onRequestConsumed(uint256 principalAssets, uint256 yieldAssets) public nonReentrant {
        if (requests.length >= MAX_REQUESTS) revert TooManyRequests();
        if (requestIndex[msg.sender] > 0) revert AlreadyRequest();
        if (principalAssets < minAssetsPerRequest) revert TooSmallRequest();
        if (principalAssets > maxAssetsPerRequest) revert TooLargeRequest();
        if (principalAssets > 0 && yieldAssets * YIELD_PRECISION / principalAssets < minYieldPerRequest) revert TooLowYield();
        if (IThreeFWhitelist(requestWhitelist).isWhitelisted(msg.sender) != Whitelisted) revert NotRequest();
        address asset = IERC4626(vault).asset();
        if (asset != IThreeFRequest(msg.sender).asset()) revert WrongAsset();
        requests.push(msg.sender);
        requestIndex[msg.sender] = requests.length;
        pendingAssets[msg.sender] = principalAssets;
        emit OnRequestConsumed(msg.sender, principalAssets, yieldAssets);
    }
}
