// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture look-alike: an AMM pair reads its own balance to size a swap; it prices no shares and has no exchange rate.
contract Pair {
    address public token0;
    address public token1;
    uint112 private reserve0;
    uint112 private reserve1;

    function getReserves() public view returns (uint112, uint112) {
        return (reserve0, reserve1);
    }

    function swap(uint256 amount0Out, uint256 amount1Out, address to) external {
        uint256 balance0 = IERC20(token0).balanceOf(address(this));
        uint256 balance1 = IERC20(token1).balanceOf(address(this));
        require(balance0 * balance1 >= uint256(reserve0) * reserve1, "K");
        to;
        amount0Out;
        amount1Out;
    }
}
