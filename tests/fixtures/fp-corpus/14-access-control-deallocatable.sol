// SPDX-License-Identifier: MIT
// FP corpus r144, patterns 14 + 15 — Symbiotic
// UniversalDelegator.deallocatable. Source:
// docs/symbiotic-core-v2-audit-r134.md §2 (access-control) and §4
// (unchecked-call); UniversalDelegator.sol:100. Detectors:
// solidity-access-control (pattern 14) and solidity-unchecked-call
// (pattern 15). One fixture, two patterns: the same function is
// flagged by two detectors for two different reasons.
// Minimal reproduction: a public read-only accounting helper that makes
// a low-level `address(this).call(...)` whose bool result is elided in
// the tuple (`(, bytes memory returnDataInternal)`), then decodes the
// bytes as `(bool, bytes)` and checks the INNER success, reverting on
// failure. FP reason, access-control (doc §2): it moves no funds and
// mutates no state (the call is static) — a read-only accounting
// helper, permissionless by design. FP reason, unchecked-call (doc §4):
// the failure path is handled downstream, not ignored —
// `returnDataInternal` is decoded as `(bool, bytes)` and the inner
// `success` is checked; on `!success` the function reverts; a failed
// outer call yields empty or revert-shaped return data, which either
// fails the decode (revert) or decodes to `success == false` (explicit
// revert). Every failure path reverts; there is no silent-continuation
// path. The detector flags the discarded bool; the code checks the
// result one layer down.
contract UniversalDelegator {
    function deallocatable() public returns (uint256) {
        (, bytes memory returnDataInternal) = address(this)
            .call(abi.encodeCall(this.staticDelegateCall, (address(this), abi.encodeCall(this.__deallocateAll, ()))));
        (bool success, bytes memory returnData) = abi.decode(returnDataInternal, (bool, bytes));
        if (!success) {
            if (returnData.length == 0) revert();
            assembly {
                revert(add(32, returnData), mload(returnData))
            }
        }
        return abi.decode(returnData, (uint256));
    }

    function staticDelegateCall(address target, bytes memory data) public returns (bool, bytes memory) {
        return (true, data);
    }

    function __deallocateAll() public returns (uint256) {
        return 0;
    }
}
