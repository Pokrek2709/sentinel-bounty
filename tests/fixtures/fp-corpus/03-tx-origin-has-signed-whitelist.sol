// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 03 — Merkl DistributionCreator.hasSigned,
// whitelist half (line 158). Source:
// docs/merkl-distribution-creator-deep-pass-r129.md §2;
// DistributionCreator.sol:155-163. Detector: solidity-tx-origin.
// Minimal reproduction of ONE of the two tx.origin comparison sites in
// the `hasSigned` modifier: the whitelist check
// `userSignatureWhitelist[tx.origin] == 0`. (The signature half is
// pattern 04.) FP reason (doc §2): the modifier passes when msg.sender
// OR tx.origin is whitelisted or has accepted the current messageHash;
// the worst case traced through `_pullTokens` is attribution spoofing
// funded by the attacker's own tokens, not fund loss, and the
// OR-allowlist is documented in the modifier NatSpec.
contract DistributionCreator {
    mapping(address => uint256) public userSignatureWhitelist;

    modifier hasSigned() {
        if (
            userSignatureWhitelist[msg.sender] == 0 &&
            userSignatureWhitelist[tx.origin] == 0
        ) revert NotSigned();
        _;
    }

    function createCampaign() external hasSigned returns (bytes32) {
        return bytes32(0);
    }
}
