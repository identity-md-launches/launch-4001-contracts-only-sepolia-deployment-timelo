// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Test-only Merkle tree builder for the "odd-tail fold" this drop is named after: nodes are paired
/// left to right with sorted-pair keccak256 (what OpenZeppelin's MerkleProof verifies), and a level with an
/// odd number of nodes carries its last node up unchanged. The trailing node is never paired with a copy of
/// itself. `duplicateTail = true` builds the other convention (the tail hashed with itself) so tests can
/// show the two disagree.
library OddTailMerkle {
    function hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    function root(bytes32[] memory leaves) internal pure returns (bytes32 r) {
        (r,) = _build(leaves, 0, false);
    }

    function proof(bytes32[] memory leaves, uint256 index) internal pure returns (bytes32[] memory p) {
        (, p) = _build(leaves, index, false);
    }

    function rootDuplicatingTail(bytes32[] memory leaves) internal pure returns (bytes32 r) {
        (r,) = _build(leaves, 0, true);
    }

    function proofDuplicatingTail(bytes32[] memory leaves, uint256 index) internal pure returns (bytes32[] memory p) {
        (, p) = _build(leaves, index, true);
    }

    function _build(bytes32[] memory leaves, uint256 index, bool duplicateTail)
        private
        pure
        returns (bytes32 r, bytes32[] memory p)
    {
        uint256 n = leaves.length;
        require(n > 0, "no leaves");
        require(index < n, "index out of range");

        bytes32[] memory level = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            level[i] = leaves[i];
        }

        bytes32[] memory path = new bytes32[](256);
        uint256 depth;
        uint256 pos = index;

        while (n > 1) {
            uint256 sibling = pos ^ 1;
            if (sibling < n) {
                path[depth++] = level[sibling];
            } else if (duplicateTail) {
                path[depth++] = level[pos];
            }

            uint256 pairs = n / 2;
            for (uint256 i; i < pairs; ++i) {
                level[i] = hashPair(level[2 * i], level[2 * i + 1]);
            }
            if (n % 2 == 1) {
                level[pairs] = duplicateTail ? hashPair(level[n - 1], level[n - 1]) : level[n - 1];
                n = pairs + 1;
            } else {
                n = pairs;
            }
            pos /= 2;
        }

        r = level[0];
        p = new bytes32[](depth);
        for (uint256 i; i < depth; ++i) {
            p[i] = path[i];
        }
    }
}
