// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 09 — Ethena EthenaMinting.setDelegatedSigner
// Source: docs/ethena-usde-audit-r138.md §1;
// EthenaMinting.sol:235. Detector: solidity-access-control.
// Minimal reproduction: a public function writing a mapping row whose
// second key is always msg.sender. FP reason (doc §1): the write is
// self-scoped — the second mapping key is always `msg.sender`, so a
// caller can only grant delegation where they themselves are the
// benefactor; granting a signer is giving away one's own signing
// authority (documented design), revocable at any time; no caller can
// delegate for anyone else.
contract EthenaMinting {
    mapping(address => mapping(address => bool)) public delegatedSigner;

    event DelegatedSignerAdded(address delegateTo, address benefactor);

    function setDelegatedSigner(address _delegateTo) external {
        delegatedSigner[_delegateTo][msg.sender] = true;
        emit DelegatedSignerAdded(_delegateTo, msg.sender);
    }
}
