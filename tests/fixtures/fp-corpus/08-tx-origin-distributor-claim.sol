// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 08 — Merkl Distributor._claim tx.origin
// Source: docs/merkl-distribution-creator-deep-pass-r129.md §5;
// Distributor.sol:421-448. Detector: solidity-tx-origin.
// Minimal reproduction of the OR-allowlist clause `tx.origin != user`
// in the `_claim` authorization check (the remaining conjuncts —
// operator approvals, governor/guardian — are omitted; the site is the
// `tx.origin` comparison). FP reason (doc §5): the OR-allowlist lets a
// contract called by the user claim for the user, but the payout cannot
// be redirected — when the caller is not the user, the recipient is
// forced to the user's own set recipient (falling back to the user
// itself); `claimed` is updated before the transfer and the callback,
// so a re-entrant callback sees the claim already recorded.
contract Distributor {
    mapping(address => mapping(address => uint256)) public claimedAmounts;

    function _claim(address user, address token, uint256 amount) internal {
        if (
            msg.sender != user &&
            tx.origin != user
        ) revert NotWhitelisted();
        claimedAmounts[user][token] = amount;
    }

    function claim(address user, address token, uint256 amount) external {
        _claim(user, token, amount);
    }
}
