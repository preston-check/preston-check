// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    function deposit() external payable {
        require(msg.sender == tx.origin, "no contracts");
    }

    function claim() external {
        require(!isContract(msg.sender), "no contracts");
    }

    function viaCode(address a) external view {
        if (a.code.length == 0) { return; }
    }

    function isContract(address a) internal view returns (bool) {
        uint256 size;
        assembly { size := extcodesize(a) }
        return size > 0;
    }
}
