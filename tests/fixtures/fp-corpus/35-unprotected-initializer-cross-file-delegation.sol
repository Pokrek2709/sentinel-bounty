// SPDX-License-Identifier: MIT
// FP corpus r188, pattern 35 (child half) — Coinbase
// PermissionedDisputeGame.initialize (op-contracts anchor
// e50f6546, round 179). Detector: solidity-unprotected-initializer.
// Minimal reproduction of the CROSS-FILE super.initialize()
// delegation: the child initialize() calls super.initialize(),
// and the base FaultDisputeGame.initialize() — in the companion
// fixture `35b-unprotected-initializer-cross-file-base.sol` — is
// held by the `initialized` flag, so re-initialization is
// impossible through the child either. The two files form ONE
// pattern: the corpus test builds a file index over both and
// passes it to the detector in-process; without the index the
// delegation stays flagged (the base body is unseen). Verdict:
// suppressed with a file index (round-188 cross-file
// super.initialize() delegation); still flagged without one.
import {FaultDisputeGame} from "./35b-unprotected-initializer-cross-file-base.sol";

contract PermissionedDisputeGame is FaultDisputeGame {
    function initialize() public {
        super.initialize();
    }
}
