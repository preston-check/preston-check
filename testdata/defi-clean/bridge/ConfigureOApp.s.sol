// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture for the P-391 test: one required DVN is fine when an optional threshold adds a second verifier.
contract ConfigureOApp {
    struct UlnConfig {
        uint64 confirmations;
        uint8 requiredDVNCount;
        uint8 optionalDVNCount;
        uint8 optionalDVNThreshold;
        address[] requiredDVNs;
        address[] optionalDVNs;
    }

    function build(address[] memory required, address[] memory optional) internal pure returns (UlnConfig memory cfg) {
        cfg = UlnConfig({
            confirmations: 15,
            requiredDVNCount: 1,
            optionalDVNCount: 3,
            optionalDVNThreshold: 2,
            requiredDVNs: required,
            optionalDVNs: optional
        });
    }
}
