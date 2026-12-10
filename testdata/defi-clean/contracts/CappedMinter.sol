// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// Fixture for the P-392 test: every mint path shows a bound, a payment, a Merkle leaf or sits behind a bounded caller.
contract CappedMinter {
    uint256 public mintCap = 1000e18;
    uint256 public totalMinted;
    uint256 public mintedToday;
    uint256 public dailyMint = 100e18;
    bytes32 public root;

    function mint(address to, uint256 amount) external onlyService {
        require(totalMinted + amount <= mintCap, "over cap");
        totalMinted += amount;
        _mint(to, amount);
    }

    function mintDaily(address to, uint256 amount) external onlyService {
        require(mintedToday + amount <= dailyMint, "over the daily limit");
        mintedToday += amount;
        _mint(to, amount);
    }

    function wrap(address to, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        _mint(to, amount);
    }

    function claim(uint256 amount, bytes32[] calldata proof) external {
        require(MerkleProof.verify(proof, root, keccak256(abi.encode(msg.sender, amount))), "bad proof");
        _mint(msg.sender, amount);
    }

    function _issueInternal(address to, uint256 amount) internal {
        _mint(to, amount);
    }

    function mintable(uint256 amount) external view returns (bool) {
        return amount <= mintCap - totalMinted;
    }
}
