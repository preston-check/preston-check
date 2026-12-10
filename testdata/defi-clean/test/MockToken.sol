// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture: test/ uses the flagged pattern on purpose (an unbounded public mint); every check must exclude it.
contract MockToken {
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
