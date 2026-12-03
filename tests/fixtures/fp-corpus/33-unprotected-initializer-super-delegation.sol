// SPDX-License-Identifier: MIT
// FP corpus r181, pattern 33 — Coinbase PermissionedDisputeGame.initialize
// (op-contracts anchor e50f6546, round 179). Detector:
// solidity-unprotected-initializer. Minimal reproduction of the
// super.initialize() delegation: the child initialize() calls
// super.initialize(), and the base initialize() is held by the
// `initialized` flag — so re-initialization is impossible through
// the child either. FP reason (r179 audit doc): the flag guard in
// the base covers the delegation. Verdict: suppressed (round-181
// super.initialize() delegation narrowing).
contract FaultDisputeGame {
    bool internal initialized;

    function initialize() public {
        if (initialized) revert AlreadyInitialized();
        initialized = true;
    }
}

contract PermissionedDisputeGame is FaultDisputeGame {
    function initialize() public {
        super.initialize();
    }
}
