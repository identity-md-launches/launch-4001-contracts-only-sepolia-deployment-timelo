// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH11} from "../../src/TimeLockMerkleDropH11.sol";

/// @notice Shared deployment helpers.
/// @dev The leaves behind the production root are not part of this repository, so no test can build a
/// real proof against it. `_deployWithRoot` therefore deploys the production creation bytecode with one
/// change: every occurrence of the 32-byte production root is replaced by a root the test built. All other
/// bytes, and so all logic, are the ones the launch deploys. Tests that need no proof use the unmodified
/// contract.
abstract contract DropFixture is Test {
    bytes32 internal constant PROD_ROOT = 0xf75b3251e8ff9ec54892e1ad8b7e55ee0d4a084c62b66999cd003db3fac6101a;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;
    uint256 internal constant UNLOCK_AT = 1_798_689_600;
    uint256 internal constant EXPIRES_AT = 1_798_776_000;

    function _deployWithRoot(bytes32 newRoot) internal returns (TimeLockMerkleDropH11 deployed) {
        bytes memory code = type(TimeLockMerkleDropH11).creationCode;
        uint256 length = code.length;
        uint256 hits;
        for (uint256 i; i + 32 <= length; ++i) {
            bytes32 word;
            assembly ("memory-safe") {
                word := mload(add(add(code, 0x20), i))
            }
            if (word == PROD_ROOT) {
                assembly ("memory-safe") {
                    mstore(add(add(code, 0x20), i), newRoot)
                }
                ++hits;
                i += 31;
            }
        }
        assertGt(hits, 0, "production root not found in creation code");

        assembly ("memory-safe") {
            deployed := create(0, add(code, 0x20), mload(code))
        }
        assertTrue(address(deployed) != address(0), "patched deployment failed");
        assertEq(deployed.MERKLE_ROOT(), newRoot, "root getter not patched");
    }

    /// @dev Leaf format used by the tests only (OpenZeppelin's double-hashed standard leaf). The contract
    /// takes the leaf as given and does not depend on any format.
    function _leaf(uint256 index, address account) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(index, account))));
    }

    function _makeLeaves(uint256 n, uint256 seed)
        internal
        pure
        returns (bytes32[] memory leaves, address[] memory accounts)
    {
        leaves = new bytes32[](n);
        accounts = new address[](n);
        for (uint256 i; i < n; ++i) {
            accounts[i] = address(uint160(uint256(keccak256(abi.encode("claimant", seed, i)))));
            leaves[i] = _leaf(i, accounts[i]);
        }
    }
}
