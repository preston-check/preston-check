// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture: test/ uses the flagged pattern on purpose (rate from the raw balance, no seeding); every check must exclude it.
contract MarketMock {
    IERC20 public underlying;
    uint256 public totalSupply;

    function exchangeRateStored() public view returns (uint256) {
        if (totalSupply == 0) {
            return 1e18;
        }
        return (underlying.balanceOf(address(this)) * 1e18) / totalSupply;
    }
}
