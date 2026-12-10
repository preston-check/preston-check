// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture for the P-394 test: a Compound-style market whose rate follows the raw token balance and whose
// first depositor sets the price.
contract LendingMarket {
    IERC20 public underlying;
    uint256 public totalSupply;
    uint256 public totalBorrows;
    uint256 public initialExchangeRateMantissa = 2e16;

    function getCash() public view returns (uint256) {
        return underlying.balanceOf(address(this));
    }

    function exchangeRateStored() public view returns (uint256) {
        if (totalSupply == 0) {
            return initialExchangeRateMantissa;
        }
        return ((getCash() + totalBorrows) * 1e18) / totalSupply;
    }
}
