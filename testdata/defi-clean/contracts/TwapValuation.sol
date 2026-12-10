// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture for the P-394 test: slot0 is read only for the tick, the price comes from observe(), and the update is keeper-only.
contract TwapValuation {
    address public pool;
    uint256 public totalAum;
    uint256 public shares;

    function currentTick() external view returns (int24 tick) {
        (, tick, , , , , ) = IUniswapV3Pool(pool).slot0();
    }

    function twapTick(uint32 window) public view returns (int24) {
        uint32[] memory secondsAgos = new uint32[](2);
        secondsAgos[0] = window;
        (int56[] memory cumulatives, ) = IUniswapV3Pool(pool).observe(secondsAgos);
        return int24((cumulatives[1] - cumulatives[0]) / int56(uint56(window)));
    }

    function updateTotalAum() external onlyRole(KEEPER_ROLE) {
        totalAum = uint256(int256(twapTick(1800))) * shares;
    }
}
