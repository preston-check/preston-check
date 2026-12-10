// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture look-alike: an interface only declares mint; it has no body to bound.
interface IMinter {
    function mint(address to, uint256 amount) external;
    function mintBatch(address[] calldata to, uint256[] calldata amounts) external;
}
