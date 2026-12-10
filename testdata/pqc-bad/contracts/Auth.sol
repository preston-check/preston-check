// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Auth {
    function authorise(bytes32 digest, uint8 v, bytes32 r, bytes32 s, address owner) external pure returns (bool) {
        return ecrecover(digest, v, r, s) == owner;
    }
}
