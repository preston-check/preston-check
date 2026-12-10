// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture for the P-394 test: the same market is paused for minting and left with a collateral factor.
contract Retire {
    function run(address comptroller, address cOld) external {
        IComptroller(comptroller)._setCollateralFactor(cOld, 0.75e18);
        IComptroller(comptroller)._setMintPaused(cOld, true);
    }
}
