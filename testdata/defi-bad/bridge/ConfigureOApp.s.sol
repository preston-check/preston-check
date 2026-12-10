// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture for the P-391 test: a LayerZero security config with one required DVN and a zero threshold.
contract ConfigureOApp {
    struct UlnConfig {
        uint64 confirmations;
        uint8 requiredDVNCount;
        uint8 optionalDVNCount;
        uint8 optionalDVNThreshold;
        address[] requiredDVNs;
        address[] optionalDVNs;
    }

    function build(address dvn) internal pure returns (UlnConfig memory cfg) {
        address[] memory required = new address[](1);
        required[0] = dvn;
        cfg = UlnConfig({
            confirmations: 15,
            requiredDVNCount: 1,
            optionalDVNCount: 0,
            optionalDVNThreshold: 0,
            requiredDVNs: required,
            optionalDVNs: new address[](0)
        });
    }
}
