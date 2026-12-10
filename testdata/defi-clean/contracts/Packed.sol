// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture look-alike: abi.encodePacked is Solidity, covered by P-717, and is out of scope for P-393.
contract Packed {
    function id(string calldata a, string calldata b) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b));
    }
}
