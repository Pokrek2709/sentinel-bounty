// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// SYNTHETIC file: minimal reproduction of the unprotected-initializer
// pattern (CWE-862, SWC-112 initialization half). NOT a real contract's
// source. Pattern source in the real world: upgradeable proxy contracts
// whose initialize() entry point is callable by anyone because it
// carries neither the OpenZeppelin `initializer` modifier nor any
// access control — the classic outcome is an ownership takeover of the
// proxy (cf. the Parity multisig wallet initialization incident and
// the OpenZeppelin Initializable documentation warning that initialize
// must be protected). The detector flags an external/public function
// named exactly `initialize` with no initializer/reinitializer
// modifier and no access control.
contract UnprotectedVault {
    address public owner;
    uint256 public totalDeposited;

    function initialize(address _owner) external {
        owner = _owner;
        totalDeposited = 0;
    }

    function deposit() external payable {
        totalDeposited += msg.value;
    }
}
