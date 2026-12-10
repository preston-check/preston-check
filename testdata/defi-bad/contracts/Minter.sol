// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture for the P-392 test: the amount comes from the caller or from an off-chain signer.
contract StableMinter {
    address public serviceSigner;
    // Declared but never used by the mint paths below, so it must not hide them.
    uint256 public supplyLabel = 1000000;

    function mint(address to, uint256 amount) external onlyService {
        _mint(to, amount);
    }

    function completeMintWithSig(address to, uint256 mintAmount, bytes calldata sig) external {
        address signer = ECDSA.recover(keccak256(abi.encode(to, mintAmount)), sig);
        require(signer == serviceSigner, "bad signer");
        _mint(to, mintAmount);
    }
}
