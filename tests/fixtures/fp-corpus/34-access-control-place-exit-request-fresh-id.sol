// SPDX-License-Identifier: GPL-2.0-or-later
// FP corpus r188, pattern 34 — Lido Erc4626ExitBook.placeExitRequest
// (lido-lend-audit-r145, `lend-markets/src/periphery/Erc4626ExitBook.sol:95`).
// Detector: solidity-access-control. Minimal reproduction of the
// flagged shape: the write `vaultOf[id] = vault` stores the vault
// for a FRESH request id, and the caller must hold and have
// approved the backing shares. The freshness lives in
// `_createRequest` (base contract) via `_book.add` (library),
// which returns `++self.nextId` — a monotonic stored counter.
// Single-file fixture (corpus convention): the real code has the
// three contracts in three files; the value-flow proof that the
// id is protocol-derived (STATE) exists at the value-flow level
// (round 188, cross-file trace `_createRequest` -> `add`), but
// NO detector rule consumes it yet — V3 needs the written VALUE
// to be STATE-derived, and `vault` is a caller-chosen parameter,
// so the finding stays until a fresh-key narrowing exists (a
// write under a protocol-fresh key can only create a new slot,
// never overwrite another user's entry). Verdict: known
// limitation (round 188: the id proof is done, the rule is not).
contract Erc4626ExitBook is ExitBookBase {
    mapping(uint256 => address) public vaultOf;
    mapping(address => bool) public isVaultAllowed;

    function placeExitRequest(address vault) external returns (uint256 id) {
        if (!isVaultAllowed[vault]) revert VaultNotAllowed();
        id = _createRequest(msg.sender);
        vaultOf[id] = vault;
    }
}

abstract contract ExitBookBase {
    ExitBookLib.State internal _book;

    function _createRequest(address account) internal returns (uint256 id) {
        id = _book.add(account);
    }
}

library ExitBookLib {
    struct State {
        uint256 nextId;
    }

    function add(State storage self, address owner) internal returns (uint256 id) {
        id = ++self.nextId;
    }
}
