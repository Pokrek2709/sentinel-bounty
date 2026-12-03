// SPDX-License-Identifier: MIT
// FP corpus r179, pattern 26 — Coinbase FaultDisputeGame.initialize
// (FaultDisputeGame.sol:242, anchor e50f6546). Detector:
// solidity-unprotected-initializer. Minimal reproduction of the
// one-shot bool flag: `bool internal initialized;` checked with
// `if (initialized) revert AlreadyInitialized();` before
// `initialized = true;` in the same body. FP reason (r179 audit
// doc): the second call reverts on the flag, exactly as the
// `initializer` modifier would make it. Verdict: suppressed
// (round-179 one-shot-flag narrowing in
// solidity-unprotected-initializer.js). Simplification vs the real
// code: the game-parameter writes between the check and the set are
// dropped — only the check and the set matter to the narrowing.
contract FaultDisputeGame {
    bool internal initialized;

    function initialize() public payable {
        if (initialized) revert AlreadyInitialized();
        initialized = true;
    }
}
