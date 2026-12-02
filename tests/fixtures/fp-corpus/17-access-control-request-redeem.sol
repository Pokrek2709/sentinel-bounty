// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 17 — Symbiotic WithdrawalQueue.requestRedeem
// Source: docs/symbiotic-core-v2-audit-r134.md §5;
// WithdrawalQueue.sol:103. Detector: solidity-access-control.
// Minimal reproduction: a public redeem-queue entry that pulls the
// caller's OWN shares in and mints the withdrawal NFT. (The trailing
// `sweepPending()` call of the real function is omitted; it does not
// change the flagged shape.) FP reason (doc §5): the caller transfers
// their own shares in (`safeTransferFrom(msg.sender, address(this),
// shares)`) and receives a withdrawal NFT (minted to the `receiver`
// argument, but the shares funding it always come from `msg.sender`);
// no one else's funds can be spent — permissionless redeem queue by
// design.
contract WithdrawalQueue {
    address public vault;
    uint256 public totalRequests;
    uint256 public totalRequested;

    struct WithdrawalRequest {
        uint256 shares;
        uint256 sharesClaimed;
        uint256 prevRequestSum;
    }

    mapping(uint256 => WithdrawalRequest) public requests;

    event RequestRedeem(address caller, address receiver, uint256 shares, uint256 tokenId);

    function requestRedeem(uint256 shares, address receiver) public returns (uint256 tokenId) {
        if (shares == 0) revert ZeroShares();
        IERC20(vault).safeTransferFrom(msg.sender, address(this), shares);
        tokenId = totalRequests++;
        requests[tokenId] = WithdrawalRequest({shares: shares, sharesClaimed: 0, prevRequestSum: totalRequested});
        totalRequested += shares;
        _mint(receiver, tokenId);
        emit RequestRedeem(msg.sender, receiver, shares, tokenId);
    }

    function _mint(address to, uint256 tokenId) internal {}
}
