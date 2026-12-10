// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture for the P-394 test: assets are counted in storage, and the first shares are locked at creation.
contract SeededMarket {
    uint256 public constant MINIMUM_LIQUIDITY = 1000;
    IERC20 public underlying;
    uint256 public totalSupply;
    uint256 public totalDeposited;

    function deposit(uint256 amount) external {
        uint256 shares = totalSupply == 0 ? amount - MINIMUM_LIQUIDITY : (amount * totalSupply) / totalDeposited;
        if (totalSupply == 0) {
            _mint(address(0), MINIMUM_LIQUIDITY);
        }
        totalDeposited += amount;
        _mint(msg.sender, shares);
    }

    function exchangeRateStored() public view returns (uint256) {
        return (totalDeposited * 1e18) / totalSupply;
    }

    // A donation shows up here and is ignored by the rate; it can be swept.
    function excess() public view returns (uint256) {
        return underlying.balanceOf(address(this)) - totalDeposited;
    }
}
