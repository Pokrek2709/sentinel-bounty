// SPDX-License-Identifier: MIT
// FP corpus r188, pattern 39 — LidoLend._accrueInterest
// (LidoLend.sol:695, re-pinned by supply / repay /
// liquidate / accrueInterest). Detector:
// solidity-access-control. Minimal reproduction of the
// interest-accrual write: the market id is the keccak256
// of the caller-supplied market params, and the rate
// comes from an external call to the caller-supplied IRM
// address, so the strict proof that the written value is
// protocol-derived fails. FP reason (r145 audit doc):
// the id is a hash commitment over all five market
// fields including the IRM, and _createMarket binds the
// id to the params under onlyOwner — but that proof needs
// cross-file id() resolution, which the detector does
// not do.
// Verdict: known limitation (round 188: closable only
// with cross-file resolution of MarketParamsLib.id()).
pragma solidity 0.8.36;

struct MarketParams {
    address irm;
}

struct Market {
    uint256 totalBorrowAssets;
    uint256 lastUpdate;
}

interface IIRM {
    function borrowRate(MarketParams memory params, Market memory market) external view returns (uint256);
}

contract LidoLend {
    mapping(bytes32 => Market) public markets;

    function id(MarketParams memory p) internal pure returns (bytes32) {
        return keccak256(abi.encode(p));
    }

    function supply(MarketParams memory p) external {
        bytes32 mid = id(p);
        _accrueInterest(p, mid);
    }

    function _accrueInterest(MarketParams memory p, bytes32 mid) internal {
        uint256 rate = IIRM(p.irm).borrowRate(p, markets[mid]);
        markets[mid].totalBorrowAssets += rate;
    }
}
