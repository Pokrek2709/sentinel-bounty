// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 10 — Ethena EthenaMinting.removeDelegatedSigner
// Source: docs/ethena-usde-audit-r138.md §2;
// EthenaMinting.sol:241. Detector: solidity-access-control.
// Minimal reproduction: same shape as pattern 09, clearing the row.
// FP reason (doc §2): same as pattern 09 —
// `delegatedSigner[_removedSigner][msg.sender] = false`; a caller can
// only clear their own row; removing someone else's delegation is
// impossible.
contract EthenaMinting {
    mapping(address => mapping(address => bool)) public delegatedSigner;

    event DelegatedSignerRemoved(address removedSigner, address benefactor);

    function removeDelegatedSigner(address _removedSigner) external {
        delegatedSigner[_removedSigner][msg.sender] = false;
        emit DelegatedSignerRemoved(_removedSigner, msg.sender);
    }
}
