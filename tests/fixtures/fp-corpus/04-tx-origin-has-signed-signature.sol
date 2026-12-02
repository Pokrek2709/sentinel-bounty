// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 04 — Merkl DistributionCreator.hasSigned,
// signature half (line 160). Source:
// docs/merkl-distribution-creator-deep-pass-r129.md §2;
// DistributionCreator.sol:155-163. Detector: solidity-tx-origin.
// Minimal reproduction of ONE of the two tx.origin comparison sites in
// the `hasSigned` modifier: the signature check
// `userSignatures[tx.origin] != messageHash`. (The whitelist half is
// pattern 03.) FP reason (doc §2): same OR-allowlist as pattern 03 —
// the worst case is attribution spoofing funded by the attacker's own
// tokens; the victim's predeposited balance is used only if the victim
// granted that contract an allowance, otherwise the fallback pulls the
// full amount from msg.sender (the attacker).
contract DistributionCreator {
    mapping(address => bytes32) public userSignatures;
    bytes32 public messageHash;

    modifier hasSigned() {
        if (
            userSignatures[msg.sender] != messageHash &&
            userSignatures[tx.origin] != messageHash
        ) revert NotSigned();
        _;
    }

    function createCampaign() external hasSigned returns (bytes32) {
        return bytes32(0);
    }
}
