// FP-corpus pattern 28 (Agglayer r180): unprotected-initializer
// flag where the initializer carries only `onlyInitializing`.
// OpenZeppelin `onlyInitializing` reverts on any direct external
// call (NotInitializing) — `_initializing` is true only while an
// `initializer`/`reinitializer`-guarded function executes — so
// this initialize() is not an entry point at all; it runs only
// nested inside a one-shot initializer call. The real-world shape
// is VaultBridgeTokenInitializer.initialize (Agglayer
// vault-bridge, round 180): `external onlyInitializing
// nonReentrant`, reachable only via delegatecall from
// `__VaultBridgeToken_init` (internal, `onlyInitializing`)
// invoked from GenericVaultBridgeToken.initialize /
// VbETH.initialize (external, `initializer` modifier,
// one-shot). Suppressed by the round-180 onlyInitializing
// narrowing in the unprotected-initializer detector.
// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

contract VaultBridgeTokenInitializer {
    address public owner;

    function initialize(address owner_) external onlyInitializing nonReentrant {
        owner = owner_;
    }
}
