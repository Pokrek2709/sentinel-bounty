// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 16 — Symbiotic UniversalDelegator.decreaseLimits
// Source: docs/symbiotic-core-v2-audit-r134.md §3;
// UniversalDelegator.sol:340. Detector: solidity-access-control.
// Minimal reproduction: a public function that can only ever LOWER the
// CALLER's own limits. FP reason (doc §3): it does
// `absoluteLimitOf[msg.sender] =
// absoluteLimitOf[msg.sender].saturatingSub(assets)` (and the same for
// `shareLimitOf`): it can only ever lower the caller's own limits,
// never anyone else's, and `saturatingSub` cannot underflow; an adapter
// self-limiting is the intended use (section header `PUBLIC FUNCTIONS
// (ADAPTER)`).
contract UniversalDelegator {
    mapping(address => uint256) public absoluteLimitOf;
    mapping(address => uint256) public shareLimitOf;

    event DecreaseLimits(uint256 assets, uint256 share);

    function decreaseLimits(uint256 assets, uint256 share) public nonReentrant {
        absoluteLimitOf[msg.sender] = absoluteLimitOf[msg.sender].saturatingSub(assets);
        shareLimitOf[msg.sender] = shareLimitOf[msg.sender].saturatingSub(share);
        emit DecreaseLimits(assets, share);
    }
}
