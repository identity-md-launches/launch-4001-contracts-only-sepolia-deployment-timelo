// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {TimeLockMerkleDropH11} from "../src/TimeLockMerkleDropH11.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {OddTailMerkle} from "./utils/OddTailMerkle.sol";

/// @dev Sends what it receives straight back to the drop.
contract BouncingRecipient {
    receive() external payable {
        (bool ok,) = msg.sender.call{value: msg.value}("");
        require(ok, "bounce refused");
    }
}

/// @dev Not the owner: re-enters the sweep and tries a claim while it is being paid, and keeps the answers.
contract ReenteringRecipient {
    bytes public sweepAnswer;
    bytes public claimAnswer;
    bool public anySucceeded;

    receive() external payable {
        TimeLockMerkleDropH11 drop = TimeLockMerkleDropH11(payable(msg.sender));
        (bool swept, bytes memory a) = msg.sender.call(abi.encodeCall(drop.sweepAfterExpiry, (payable(address(this)))));
        (bool claimed, bytes memory b) =
            msg.sender.call(abi.encodeCall(drop.claim, (0, bytes32(uint256(1)), new bytes32[](1))));
        sweepAnswer = a;
        claimAnswer = b;
        anySucceeded = swept || claimed;
    }
}

/// @dev Refuses ETH with a long reason, which must not leak into or replace the drop's own error.
contract VerboseRefuser {
    receive() external payable {
        bytes memory reason = new bytes(4096);
        assembly ("memory-safe") {
            revert(add(reason, 0x20), mload(reason))
        }
    }
}

/// @notice Inputs the happy path does not consider: tampered and malformed proofs, long proofs, bitmap word
/// edges in a tree with a real odd tail, hostile recipients, ETH that arrives before the contract exists,
/// and the exact bytes integrators see.
contract TimeLockMerkleDropH11AdversarialTest is DropFixture {
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address payable internal treasury = payable(makeAddr("adversarial treasury"));

    /// @dev A root whose proof for `leaf` is `depth` pseudo-random siblings. Cheap at any depth, unlike a tree.
    function _path(bytes32 leaf, uint256 seed, uint256 depth)
        internal
        pure
        returns (bytes32 root, bytes32[] memory proof)
    {
        proof = new bytes32[](depth);
        root = leaf;
        for (uint256 i; i < depth; ++i) {
            proof[i] = keccak256(abi.encode("sibling", seed, i));
            root = OddTailMerkle.hashPair(root, proof[i]);
        }
    }

    function _claim(TimeLockMerkleDropH11 drop, address who, uint256 index, bytes32 leaf, bytes32[] memory proof)
        internal
    {
        vm.prank(who);
        drop.claim(index, leaf, proof);
    }

    function _assertUntouched(TimeLockMerkleDropH11 drop, uint256 index, bytes32 leaf) internal view {
        (address claimant, bytes32 recorded, uint64 at) = drop.claimRecord(index);
        assertEq(claimant, address(0));
        assertEq(recorded, bytes32(0));
        assertEq(uint256(at), 0);
        assertFalse(drop.isClaimed(index));
        assertFalse(drop.isLeafClaimed(leaf));
        assertEq(drop.claimedBitmapWord(index >> 8), 0);
    }

    // ------------------------------------------------------------------ the whole life of one drop

    /// @dev 257 leaves: index 255 ends the first bitmap word, and index 256 starts the second and is the odd
    /// tail, carried up eight levels unpaired, so its proof is one sibling long.
    function test_lifecycle_everyBoundaryOnOneDeploymentWithAnOddTail() public {
        (bytes32[] memory leaves, address[] memory accounts) = _makeLeaves(257, 0x0dd);
        TimeLockMerkleDropH11 drop = _deployWithRoot(OddTailMerkle.root(leaves));
        bytes32[] memory tail = OddTailMerkle.proof(leaves, 256);
        bytes32[] memory last = OddTailMerkle.proof(leaves, 255);
        bytes32[] memory first = OddTailMerkle.proof(leaves, 0);
        assertEq(tail.length, 1, "the tail meets one sibling only");
        assertEq(last.length, 9);
        vm.deal(address(drop), 1 ether);

        // One second early: nobody claims, the owner does not sweep.
        vm.warp(UNLOCK_AT - 1);
        assertFalse(drop.isWindowOpen());
        vm.expectRevert(TimeLockMerkleDropH11.NotYetUnlocked.selector);
        _claim(drop, accounts[256], 256, leaves[256], tail);
        vm.expectRevert(TimeLockMerkleDropH11.NotExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);

        // First second.
        vm.warp(UNLOCK_AT);
        assertTrue(drop.isWindowOpen());
        _claim(drop, accounts[256], 256, leaves[256], tail);
        vm.expectRevert(TimeLockMerkleDropH11.AlreadyClaimed.selector);
        _claim(drop, accounts[256], 256, leaves[256], tail);
        vm.expectRevert(TimeLockMerkleDropH11.NotExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);

        // Last second.
        vm.warp(EXPIRES_AT - 1);
        assertTrue(drop.isWindowOpen());
        _claim(drop, accounts[255], 255, leaves[255], last);
        vm.expectRevert(TimeLockMerkleDropH11.AlreadyClaimed.selector);
        _claim(drop, accounts[255], 255, leaves[255], last);
        vm.expectRevert(TimeLockMerkleDropH11.NotExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);

        // Expired: claims are over, the sweep opens, and only for the owner.
        vm.warp(EXPIRES_AT);
        assertFalse(drop.isWindowOpen());
        vm.expectRevert(TimeLockMerkleDropH11.DropExpired.selector);
        _claim(drop, accounts[0], 0, leaves[0], first);
        vm.expectRevert(TimeLockMerkleDropH11.NotOwner.selector);
        vm.prank(accounts[256]);
        drop.sweepAfterExpiry(payable(accounts[256]));
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 1 ether);
        assertEq(address(drop).balance, 0);

        assertEq(drop.claimedBitmapWord(0), 1 << 255);
        assertEq(drop.claimedBitmapWord(1), 1);
        (address claimant, bytes32 leaf, uint64 at) = drop.claimRecord(256);
        assertEq(claimant, accounts[256]);
        assertEq(leaf, leaves[256]);
        assertEq(uint256(at), UNLOCK_AT);
        (claimant, leaf, at) = drop.claimRecord(255);
        assertEq(claimant, accounts[255]);
        assertEq(leaf, leaves[255]);
        assertEq(uint256(at), EXPIRES_AT - 1);
        assertFalse(drop.isClaimed(0));
    }

    // ------------------------------------------------------------------ proofs

    /// @dev Any single tampering with a valid pair is refused and consumes nothing; the untampered pair
    /// then still claims. Proofs run up to 64 siblings, deeper than any tree that could be built.
    /// forge-config: default.fuzz.runs = 1000
    function testFuzz_claim_anyTamperingIsRefused(
        bytes32 leaf,
        uint256 seed,
        uint256 depth,
        uint256 index,
        uint256 kind,
        uint256 where,
        uint8 bit
    ) public {
        depth = bound(depth, 1, 64);
        where = bound(where, 0, depth - 1);
        kind = bound(kind, 0, 4);
        (bytes32 root, bytes32[] memory proof) = _path(leaf, seed, depth);
        TimeLockMerkleDropH11 drop = _deployWithRoot(root);
        vm.warp(UNLOCK_AT);

        bytes32 badLeaf = leaf;
        bytes32[] memory bad;
        if (kind == 0) {
            badLeaf = leaf ^ bytes32(1 << bit);
            bad = proof;
        } else if (kind == 1) {
            (, bad) = _path(leaf, seed, depth);
            bad[where] = bad[where] ^ bytes32(1 << bit);
        } else if (kind == 2) {
            // one sibling left out
            bad = new bytes32[](depth - 1);
            for (uint256 i; i < bad.length; ++i) {
                bad[i] = proof[i < where ? i : i + 1];
            }
        } else if (kind == 3) {
            // one sibling given twice, the last one included: a duplicated tail
            bad = new bytes32[](depth + 1);
            for (uint256 i; i < bad.length; ++i) {
                bad[i] = proof[i <= where ? i : i - 1];
            }
        } else {
            // the root appended to its own proof
            bad = new bytes32[](depth + 1);
            for (uint256 i; i < depth; ++i) {
                bad[i] = proof[i];
            }
            bad[depth] = root;
        }

        assertFalse(drop.verifyLeaf(badLeaf, bad));
        vm.expectRevert(TimeLockMerkleDropH11.InvalidProof.selector);
        _claim(drop, alice, index, badLeaf, bad);
        _assertUntouched(drop, index, badLeaf);

        assertTrue(drop.verifyLeaf(leaf, proof));
        _claim(drop, alice, index, leaf, proof);
        assertTrue(drop.isClaimed(index));
    }

    /// @dev Zero is an ordinary leaf value here: it is recorded, and is not confused with "no record".
    function test_claim_zeroLeafIsRecordedOnce() public {
        (bytes32 root, bytes32[] memory proof) = _path(bytes32(0), 1, 3);
        TimeLockMerkleDropH11 drop = _deployWithRoot(root);
        vm.warp(UNLOCK_AT);
        assertFalse(drop.isLeafClaimed(bytes32(0)));
        _claim(drop, alice, 7, bytes32(0), proof);
        (address claimant, bytes32 leaf, uint64 at) = drop.claimRecord(7);
        assertEq(claimant, alice);
        assertEq(leaf, bytes32(0));
        assertEq(uint256(at), UNLOCK_AT);
        assertTrue(drop.isLeafClaimed(bytes32(0)));

        vm.expectRevert(TimeLockMerkleDropH11.LeafAlreadyClaimed.selector);
        _claim(drop, alice, 8, bytes32(0), proof);
    }

    /// @dev Calldata that does not decode reverts without data, at a time a claim would pass, and records
    /// nothing.
    function test_claim_malformedCalldataReverts() public {
        (bytes32 root, bytes32[] memory proof) = _path(bytes32(uint256(5)), 2, 2);
        TimeLockMerkleDropH11 drop = _deployWithRoot(root);
        vm.warp(UNLOCK_AT);
        bytes memory good = abi.encodeCall(drop.claim, (0, bytes32(uint256(5)), proof));
        bytes4 selector = drop.claim.selector;

        bytes[] memory bad = new bytes[](6);
        bad[0] = abi.encodePacked(selector); // no arguments
        bad[1] = _head(good, good.length - 32); // last sibling missing
        bad[2] = _head(good, good.length - 1); // last byte missing
        bad[3] = abi.encodePacked(selector, uint256(0), uint256(5), uint256(96), type(uint256).max); // length
        bad[4] = abi.encodePacked(selector, uint256(0), uint256(5), type(uint256).max); // offset
        bad[5] = abi.encodePacked(selector, uint256(0), uint256(5), uint256(96), uint256(3), proof[0], proof[1]);
        for (uint256 i; i < bad.length; ++i) {
            vm.prank(alice);
            (bool ok, bytes memory answer) = address(drop).call(bad[i]);
            assertFalse(ok, "malformed calldata accepted");
            assertEq(answer.length, 0, "a decoding failure is not one of the drop's errors");
        }
        _assertUntouched(drop, 0, bytes32(uint256(5)));

        vm.prank(alice);
        (bool accepted,) = address(drop).call(good);
        assertTrue(accepted, "the well-formed calldata these were cut from claims");
    }

    function _head(bytes memory data, uint256 length) internal pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i; i < length; ++i) {
            out[i] = data[i];
        }
    }

    /// @dev Claims by two callers at two moments do not touch each other's record, wherever the indexes are.
    function testFuzz_claim_recordsAreIndependent(uint256 a, uint256 b, uint256 t1, uint256 t2) public {
        if (a == b) b = a ^ 1;
        t1 = bound(t1, UNLOCK_AT, EXPIRES_AT - 1);
        t2 = bound(t2, t1, EXPIRES_AT - 1);
        (bytes32[] memory leaves,) = _makeLeaves(3, 0xab);
        TimeLockMerkleDropH11 drop = _deployWithRoot(OddTailMerkle.root(leaves));

        vm.warp(t1);
        _claim(drop, alice, a, leaves[0], OddTailMerkle.proof(leaves, 0));
        vm.warp(t2);
        _claim(drop, bob, b, leaves[2], OddTailMerkle.proof(leaves, 2));

        (address claimant, bytes32 leaf, uint64 at) = drop.claimRecord(a);
        assertEq(claimant, alice);
        assertEq(leaf, leaves[0]);
        assertEq(uint256(at), t1);
        (claimant, leaf, at) = drop.claimRecord(b);
        assertEq(claimant, bob);
        assertEq(leaf, leaves[2]);
        assertEq(uint256(at), t2);
        assertTrue(drop.isClaimed(a) && drop.isClaimed(b));
    }

    // ------------------------------------------------------------------ what integrators decode

    /// @dev Written with literal signatures, so a changed type, order or `indexed` breaks it even where a
    /// test that uses the contract's own types would follow the change.
    function test_abi_claimLogAndViewsAreTheOnesInTheBrief() public {
        (bytes32[] memory leaves,) = _makeLeaves(2, 0xab1);
        TimeLockMerkleDropH11 drop = _deployWithRoot(OddTailMerkle.root(leaves));
        bytes32[] memory proof = OddTailMerkle.proof(leaves, 1);
        vm.warp(UNLOCK_AT + 9);

        vm.recordLogs();
        vm.prank(alice);
        (bool ok, bytes memory answer) =
            address(drop).call(abi.encodeWithSignature("claim(uint256,bytes32,bytes32[])", 300, leaves[1], proof));
        assertTrue(ok);
        assertEq(answer.length, 0);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1, "one event per claim");
        assertEq(logs[0].emitter, address(drop));
        assertEq(logs[0].topics.length, 4);
        assertEq(logs[0].topics[0], keccak256("DropClaimed(uint8,uint256,address,bytes32,uint64)"));
        assertEq(uint256(logs[0].topics[1]), 11);
        assertEq(uint256(logs[0].topics[2]), 300);
        assertEq(logs[0].topics[3], bytes32(uint256(uint160(alice))));
        assertEq(logs[0].data, abi.encode(leaves[1], UNLOCK_AT + 9));

        assertEq(_view(drop, abi.encodeWithSignature("isClaimed(uint256)", 300)), abi.encode(true));
        assertEq(
            _view(drop, abi.encodeWithSignature("claimRecord(uint256)", 300)),
            abi.encode(alice, leaves[1], UNLOCK_AT + 9)
        );
        assertEq(
            _view(drop, abi.encodeWithSignature("verifyLeaf(bytes32,bytes32[])", leaves[1], proof)), abi.encode(true)
        );
        assertEq(_view(drop, abi.encodeWithSignature("isWindowOpen()")), abi.encode(true));
        assertEq(_view(drop, abi.encodeWithSignature("symbol()")), abi.encode("TLMD11"));
        assertEq(_view(drop, abi.encodeWithSignature("totalSupply()")), abi.encode(uint256(0)));
        assertEq(_view(drop, abi.encodeWithSignature("DROP_HOUR()")), abi.encode(uint256(11)));
    }

    function _view(TimeLockMerkleDropH11 drop, bytes memory data) internal view returns (bytes memory answer) {
        bool ok;
        (ok, answer) = address(drop).staticcall(data);
        assertTrue(ok);
    }

    function test_abi_errorsAreTheBareNamesInTheBrief() public pure {
        assertEq(TimeLockMerkleDropH11.NotYetUnlocked.selector, bytes4(keccak256("NotYetUnlocked()")));
        assertEq(TimeLockMerkleDropH11.DropExpired.selector, bytes4(keccak256("DropExpired()")));
        assertEq(TimeLockMerkleDropH11.AlreadyClaimed.selector, bytes4(keccak256("AlreadyClaimed()")));
        assertEq(TimeLockMerkleDropH11.InvalidProof.selector, bytes4(keccak256("InvalidProof()")));
    }

    // ------------------------------------------------------------------ powers the owner must not have

    /// @dev The owner has one power. None of the usual administrative, token or proxy entry points answer,
    /// even to the owner and even after expiry.
    function test_owner_hasNoOtherEntryPoint() public {
        TimeLockMerkleDropH11 drop = new TimeLockMerkleDropH11();
        vm.deal(address(drop), 1 ether);
        string[16] memory signatures = [
            "pause()",
            "unpause()",
            "initialize()",
            "initialize(address)",
            "upgradeTo(address)",
            "upgradeToAndCall(address,bytes)",
            "proxiableUUID()",
            "implementation()",
            "setMerkleRoot(bytes32)",
            "setOwner(address)",
            "transferOwnership(address)",
            "withdraw()",
            "setFee(uint256)",
            "mint(address,uint256)",
            "transfer(address,uint256)",
            "balanceOf(address)"
        ];
        uint256[3] memory times = [UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT];
        for (uint256 t; t < times.length; ++t) {
            vm.warp(times[t]);
            for (uint256 i; i < signatures.length; ++i) {
                vm.prank(OWNER);
                (bool ok,) =
                    address(drop).call(abi.encodePacked(bytes4(keccak256(bytes(signatures[i]))), OWNER, new bytes(76)));
                assertFalse(ok, signatures[i]);
            }
        }
        assertEq(address(drop).balance, 1 ether);
        assertEq(drop.owner(), OWNER);
        assertEq(drop.MERKLE_ROOT(), PROD_ROOT);
    }

    // ------------------------------------------------------------------ ETH

    /// @dev The launch sends no ETH and the constructor takes none; ETH already at the address is kept and
    /// follows the same rule as any other.
    function test_eth_constructorRefusesValueAndEarlierBalanceIsSweepable() public {
        bytes memory code = type(TimeLockMerkleDropH11).creationCode;
        vm.deal(address(this), 1);
        address refused;
        address deployed;
        assembly ("memory-safe") {
            refused := create2(1, add(code, 0x20), mload(code), 0x22)
        }
        assertEq(refused, address(0), "the constructor is not payable");

        address predicted = vm.computeCreate2Address(bytes32(uint256(0x22)), keccak256(code), address(this));
        vm.deal(predicted, 3 ether);
        assembly ("memory-safe") {
            deployed := create2(0, add(code, 0x20), mload(code), 0x22)
        }
        assertEq(deployed, predicted);
        TimeLockMerkleDropH11 drop = TimeLockMerkleDropH11(payable(deployed));
        assertEq(deployed.balance, 3 ether);

        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH11.NotExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 3 ether);
    }

    function test_sweep_reenteringRecipientGetsNothingMore() public {
        TimeLockMerkleDropH11 drop = new TimeLockMerkleDropH11();
        ReenteringRecipient recipient = new ReenteringRecipient();
        vm.deal(address(drop), 2 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(recipient)));

        assertFalse(recipient.anySucceeded());
        assertEq(recipient.sweepAnswer(), abi.encodePacked(ReentrancyGuard.ReentrancyGuardReentrantCall.selector));
        assertEq(recipient.claimAnswer(), abi.encodePacked(TimeLockMerkleDropH11.DropExpired.selector));
        assertEq(address(recipient).balance, 2 ether);

        // The guard is released again: ETH that arrives later can still be swept.
        vm.deal(address(drop), 1 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 1 ether);
    }

    function test_sweep_bouncingRecipientLosesNoEth() public {
        TimeLockMerkleDropH11 drop = new TimeLockMerkleDropH11();
        address payable bouncer = payable(address(new BouncingRecipient()));
        vm.deal(address(drop), 2 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(bouncer);
        assertEq(address(drop).balance, 2 ether);
        assertEq(bouncer.balance, 0);

        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 2 ether);
        assertEq(address(drop).balance, 0);
    }

    function test_sweep_longRefusalIsReportedAsSweepFailed() public {
        TimeLockMerkleDropH11 drop = new TimeLockMerkleDropH11();
        address payable refuser = payable(address(new VerboseRefuser()));
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        (bool ok, bytes memory answer) = address(drop).call(abi.encodeCall(drop.sweepAfterExpiry, (refuser)));
        assertFalse(ok);
        assertEq(answer, abi.encodePacked(TimeLockMerkleDropH11.SweepFailed.selector));
        assertEq(address(drop).balance, 1 ether);
    }

    /// @dev Who is told what: a stranger is refused as a stranger at any time, and the owner is told the
    /// drop is not over before a bad recipient is mentioned.
    function test_sweep_orderOfRefusals() public {
        TimeLockMerkleDropH11 drop = new TimeLockMerkleDropH11();
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH11.NotOwner.selector);
        vm.prank(alice);
        drop.sweepAfterExpiry(payable(address(0)));
        vm.expectRevert(TimeLockMerkleDropH11.NotExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(0)));
    }
}
