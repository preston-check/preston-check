// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

contract Auth {
    // Pluggable: EOAs via ECDSA, contract accounts via ERC-1271 (so the scheme can change).
    function authorise(bytes32 digest, bytes calldata sig, address owner) external view returns (bool) {
        return SignatureChecker.isValidSignatureNow(owner, digest, sig);
    }
}
