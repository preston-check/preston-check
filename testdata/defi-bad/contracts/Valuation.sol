// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture for the P-394 test: a spot price from slot0, and a total-assets update anyone can call that reads a Curve quote.
contract Valuation {
    address public pool;
    address public curve;
    uint256 public totalAum;
    uint256 public shares;

    function spotSqrtPrice() external view returns (uint160 p) {
        (p, , , , , , ) = IUniswapV3Pool(pool).slot0();
    }

    function updateTotalAum() external {
        totalAum = ICurvePool(curve).get_dy(0, 1, 1e18) * shares;
    }
}
