// Fixture for the round-164 G-13 harness wiring test: a Solidity
// file carrying bracket arithmetic in code, so that without the
// Rust language gate rust-unchecked-arithmetic would fire on it.
// The label (labels-rust-override.json) carries function null,
// so any finding from the detector would count as caught — the
// test only passes when the gate refuses the file.
pragma solidity ^0.8.0;

contract GateBracket {
    function get(uint256[] calldata data, uint256 i) external pure returns (uint256) {
        return data[i + 1];
    }
}
