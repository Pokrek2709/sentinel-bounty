// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 22 — Symbiotic BaseDelegator.setMaxNetworkLimit
// Source: docs/symbiotic-core-v2-audit-r134.md §10;
// BaseDelegator.sol:118. Detector: solidity-access-control.
// Minimal reproduction: an external function whose access control is a
// single inline registry-membership check — the first line reverts
// unless the caller is a registered network — and whose written
// subnetwork is derived from msg.sender. FP reason (doc §10): the
// first line reverts unless the caller is a registered network
// (`IRegistry(NETWORK_REGISTRY).isEntity(msg.sender)`), and the
// subnetwork written is derived from `msg.sender`
// (`(msg.sender).subnetwork(identifier)`) — a network can only set its
// OWN subnetwork's limit; inline access control the detector does not
// model.
contract BaseDelegator {
    mapping(bytes32 => uint256) public maxNetworkLimit;
    address public networkRegistry;

    event SetMaxNetworkLimit(bytes32 subnetwork, uint256 amount);

    function setMaxNetworkLimit(uint96 identifier, uint256 amount) external nonReentrant {
        if (!IRegistry(networkRegistry).isEntity(msg.sender)) revert NotNetwork();
        bytes32 subnetwork = (msg.sender).subnetwork(identifier);
        if (maxNetworkLimit[subnetwork] == amount) revert AlreadySet();
        maxNetworkLimit[subnetwork] = amount;
        _setMaxNetworkLimit(subnetwork, amount);
        emit SetMaxNetworkLimit(subnetwork, amount);
    }

    function _setMaxNetworkLimit(bytes32 subnetwork, uint256 amount) internal {}
}
