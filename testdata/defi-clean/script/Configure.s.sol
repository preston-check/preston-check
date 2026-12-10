// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture for the P-394 test: one market is paused and a different market gets a collateral factor.
contract Configure {
    function run(address comptroller, address cOld, address cActive) external {
        IComptroller(comptroller)._setCollateralFactor(cActive, 0.7e18);
        IComptroller(comptroller)._setMintPaused(cOld, true);
    }
}
