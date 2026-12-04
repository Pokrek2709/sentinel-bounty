// SPDX-License-Identifier: MIT
// FP corpus r188, pattern 35 (base half) — the FaultDisputeGame
// side of the cross-file super.initialize() delegation. See
// `35-unprotected-initializer-cross-file-delegation.sol` for the
// pattern; this file is the base the child delegates to. It is
// NOT a standalone pattern: the corpus test indexes both files
// together and asserts the child's initialize() is suppressed
// with the index (and still flagged without it).
contract FaultDisputeGame {
    bool internal initialized;

    function initialize() public {
        if (initialized) revert AlreadyInitialized();
        initialized = true;
    }
}
