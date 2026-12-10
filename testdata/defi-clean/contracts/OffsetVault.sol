// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture for the P-394 test: the share price reads the balance, but a virtual offset makes a donation uneconomic.
contract OffsetVault is ERC4626 {
    function totalAssets() public view override returns (uint256) {
        return IERC20(asset()).balanceOf(address(this));
    }

    function _decimalsOffset() internal pure override returns (uint8) {
        return 6;
    }

    function convertToShares(uint256 assets) public view override returns (uint256) {
        if (totalSupply() == 0) {
            return assets * 10 ** _decimalsOffset();
        }
        return super.convertToShares(assets);
    }
}
