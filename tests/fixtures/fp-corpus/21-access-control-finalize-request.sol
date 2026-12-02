// SPDX-License-Identifier: MIT
// FP corpus r144, pattern 21 — Symbiotic ThreeFAdapter.finalizeRequest
// Source: docs/symbiotic-core-v2-audit-r134.md §9;
// ThreeFAdapter.sol:185. Detector: solidity-access-control.
// Minimal reproduction: a permissionless-by-design public function that
// removes a request from the adapter's bookkeeping and burns it, with
// the burn's proceeds going to the adapter itself, never to the caller.
// FP reason (doc §9): it removes the request from bookkeeping and calls
// `IThreeFRequest(request).burnAll(address(this), address(this))` — the
// burn's proceeds go to the adapter itself, never to the caller, so
// there is no theft path. Residual note from the doc (not a finding):
// whether premature finalization of a live request could forfeit yield
// depends on the external 3F request contract's `burnAll` semantics,
// whose source is outside the fetched Core V2 scope.
contract ThreeFAdapter {
    address[] public requests;
    mapping(address => uint256) public requestIndex;
    mapping(address => uint256) public pendingAssets;

    event FinalizeRequest(address request);

    function finalizeRequest(address request) public nonReentrant {
        address lastRequest = requests[requests.length - 1];
        uint256 index = requestIndex[request];
        requests.pop();
        requestIndex[request] = 0;
        pendingAssets[request] = 0;
        if (request != lastRequest) {
            requests[index - 1] = lastRequest;
            requestIndex[lastRequest] = index;
        }
        IThreeFRequest(request).burnAll(address(this), address(this));
        emit FinalizeRequest(request);
    }
}
