// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    address public owner;

    // EIP-7702: do not rely on tx.origin or extcodesize to exclude contracts.
    function claim() external {
        require(msg.sender == owner, "only owner");
    }
}
