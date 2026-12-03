// SPDX-License-Identifier: MIT
// FP corpus r179, pattern 27 — Coinbase PermissionedDisputeGame.initialize
// (PermissionedDisputeGame.sol:75, anchor e50f6546). Detector:
// solidity-tx-origin. Minimal reproduction of the permissioned
// initialize check: `if (tx.origin != proposer()) revert BadAuth();` —
// falling through requires tx.origin == proposer, an allow-list.
// FP reason (r179 audit doc): the OP Stack specification MANDATES
// exactly this check in permissioned variants ("MUST revert if
// tx.origin is not the proposer in permissioned variants"), so the
// shape is known, specified design, not an oversight. Verdict: known
// limitation — the `!=` shape is deliberately still flagged (round-178
// doc: falling through requires tx.origin == owner is exactly the
// phishing shape, an allow-list), and the detector cannot know the
// spec mandates it here. Simplification vs the real code: the
// super.initialize() call is dropped (the tx-origin detector does not
// model it) and proposer() is a stub returning a stored address.
contract PermissionedDisputeGame {
    address internal _proposer;

    function proposer() public view returns (address) {
        return _proposer;
    }

    function initialize() public payable {
        if (tx.origin != proposer()) revert BadAuth();
    }
}
