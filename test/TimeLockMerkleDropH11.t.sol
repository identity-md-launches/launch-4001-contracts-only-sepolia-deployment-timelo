// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {TimeLockMerkleDropH11} from "../src/TimeLockMerkleDropH11.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {OddTailMerkle} from "./utils/OddTailMerkle.sol";

/// @dev Stands in for the owner in the reentrancy test: sweeps to itself and tries to sweep again from
/// inside the ETH transfer, recording how the second call ended.
contract ReenteringOwner {
    TimeLockMerkleDropH11 public target;
    uint256 public reentries;
    bytes4 public reentryError;

    function sweep(TimeLockMerkleDropH11 target_) external {
        target = target_;
        target_.sweepAfterExpiry(payable(address(this)));
    }

    receive() external payable {
        ++reentries;
        try target.sweepAfterExpiry(payable(address(this))) {
            reentryError = bytes4(0);
        } catch (bytes memory reason) {
            reentryError = bytes4(reason);
        }
    }
}

contract RejectsEth {
    receive() external payable {
        revert("no thanks");
    }
}

contract TimeLockMerkleDropH11Test is DropFixture {
    uint256 internal constant LEAF_COUNT = 11;

    /// @dev Unmodified production contract.
    TimeLockMerkleDropH11 internal prod;
    /// @dev Production bytecode with the root replaced by `testRoot` (see DropFixture).
    TimeLockMerkleDropH11 internal drop;

    bytes32[] internal leaves;
    address[] internal accounts;
    bytes32 internal testRoot;

    address internal stranger = makeAddr("stranger");
    address payable internal treasury = payable(makeAddr("treasury"));

    function setUp() public {
        (bytes32[] memory l, address[] memory a) = _makeLeaves(LEAF_COUNT, 0x5a17a);
        for (uint256 i; i < LEAF_COUNT; ++i) {
            leaves.push(l[i]);
            accounts.push(a[i]);
        }
        testRoot = OddTailMerkle.root(l);
        prod = new TimeLockMerkleDropH11();
        drop = _deployWithRoot(testRoot);
    }

    function _proof(uint256 index) internal view returns (bytes32[] memory) {
        return OddTailMerkle.proof(leaves, index);
    }

    function _claimAs(address who, uint256 index) internal {
        vm.prank(who);
        drop.claim(index, leaves[index], _proof(index));
    }

    function _assertRecord(TimeLockMerkleDropH11 d, uint256 index, address claimant, bytes32 leaf, uint256 at)
        internal
        view
    {
        (address c, bytes32 l, uint64 t) = d.claimRecord(index);
        assertEq(c, claimant, "claimant");
        assertEq(l, leaf, "leaf");
        assertEq(uint256(t), at, "claimedAt");
        assertEq(d.isClaimed(index), claimant != address(0), "isClaimed");
    }

    // ------------------------------------------------------------------ deployment and constants

    function test_constantsMatchTheBrief() public view {
        assertEq(prod.DROP_HOUR(), 11);
        assertEq(prod.UNLOCK_AT(), 1_798_689_600);
        assertEq(prod.EXPIRES_AT(), 1_798_776_000);
        assertEq(prod.EXPIRES_AT() - prod.UNLOCK_AT(), 86_400);
        assertEq(prod.EXPIRES_AT() - prod.UNLOCK_AT(), 24 hours);
        assertEq(prod.MERKLE_ROOT(), 0xf75b3251e8ff9ec54892e1ad8b7e55ee0d4a084c62b66999cd003db3fac6101a);
        assertEq(prod.symbol(), "TLMD11");
        assertEq(prod.totalSupply(), 0);
    }

    function test_ownerIsTheLaunchOwnerNotTheDeployer() public view {
        assertEq(prod.owner(), 0x293a101C65A367263141E0F354f1c6fCD190CEf3);
        assertTrue(prod.owner() != address(this), "deployer must not own");
        assertTrue(prod.owner() != tx.origin, "tx.origin must not own");
    }

    function test_deploysFromBareCreationCodeWithinSizeLimit() public {
        bytes memory code = type(TimeLockMerkleDropH11).creationCode;
        address deployed;
        assembly ("memory-safe") {
            deployed := create2(0, add(code, 0x20), mload(code), 0x11)
        }
        assertTrue(deployed != address(0), "no constructor arguments are needed");
        assertGt(deployed.code.length, 0);
        assertLe(deployed.code.length, 24_576);
        assertEq(deployed.balance, 0);
        assertEq(TimeLockMerkleDropH11(payable(deployed)).owner(), OWNER);
    }

    function testFuzz_constructorNeverRevertsOnTimestamp(uint256 timestamp) public {
        vm.warp(timestamp);
        TimeLockMerkleDropH11 d = new TimeLockMerkleDropH11();
        assertEq(d.totalSupply(), 0);
        assertEq(d.isWindowOpen(), timestamp >= UNLOCK_AT && timestamp < EXPIRES_AT);
    }

    function test_constructorWorksBeforeInsideAndAfterTheWindow() public {
        uint256[5] memory times = [uint256(0), UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT, type(uint256).max];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            assertGt(address(new TimeLockMerkleDropH11()).code.length, 0);
        }
    }

    // ------------------------------------------------------------------ window

    function test_isWindowOpen_boundaries() public {
        vm.warp(UNLOCK_AT - 1);
        assertFalse(prod.isWindowOpen());
        vm.warp(UNLOCK_AT);
        assertTrue(prod.isWindowOpen());
        vm.warp(EXPIRES_AT - 1);
        assertTrue(prod.isWindowOpen());
        vm.warp(EXPIRES_AT);
        assertFalse(prod.isWindowOpen());
    }

    function testFuzz_isWindowOpen(uint256 timestamp) public {
        vm.warp(timestamp);
        assertEq(prod.isWindowOpen(), timestamp >= UNLOCK_AT && timestamp < EXPIRES_AT);
    }

    // ------------------------------------------------------------------ claim: time boundaries

    function test_claim_revertsOneSecondBeforeUnlock() public {
        vm.warp(UNLOCK_AT - 1);
        bytes32[] memory proof = _proof(3);
        assertTrue(drop.verifyLeaf(leaves[3], proof), "proof is valid, only the time is wrong");
        vm.expectRevert(TimeLockMerkleDropH11.NotYetUnlocked.selector);
        vm.prank(accounts[3]);
        drop.claim(3, leaves[3], proof);
        _assertRecord(drop, 3, address(0), bytes32(0), 0);
    }

    function test_claim_succeedsExactlyAtUnlock() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = _proof(3);
        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH11.DropClaimed(11, 3, accounts[3], leaves[3], uint64(UNLOCK_AT));
        vm.prank(accounts[3]);
        drop.claim(3, leaves[3], proof);
        _assertRecord(drop, 3, accounts[3], leaves[3], UNLOCK_AT);
    }

    function test_claim_succeedsOneSecondBeforeExpiry() public {
        vm.warp(EXPIRES_AT - 1);
        bytes32[] memory proof = _proof(10);
        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH11.DropClaimed(11, 10, accounts[10], leaves[10], uint64(EXPIRES_AT - 1));
        vm.prank(accounts[10]);
        drop.claim(10, leaves[10], proof);
        _assertRecord(drop, 10, accounts[10], leaves[10], EXPIRES_AT - 1);
    }

    function test_claim_revertsExactlyAtExpiry() public {
        vm.warp(EXPIRES_AT);
        bytes32[] memory proof = _proof(3);
        assertTrue(drop.verifyLeaf(leaves[3], proof), "proof is valid, only the time is wrong");
        vm.expectRevert(TimeLockMerkleDropH11.DropExpired.selector);
        vm.prank(accounts[3]);
        drop.claim(3, leaves[3], proof);
        _assertRecord(drop, 3, address(0), bytes32(0), 0);
    }

    function test_claim_duplicateReverts() public {
        vm.warp(UNLOCK_AT);
        _claimAs(accounts[3], 3);

        bytes32[] memory proof = _proof(3);
        vm.expectRevert(TimeLockMerkleDropH11.AlreadyClaimed.selector);
        vm.prank(accounts[3]);
        drop.claim(3, leaves[3], proof);

        // Later in the window, and from another caller, it is still refused and the record is untouched.
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH11.AlreadyClaimed.selector);
        vm.prank(stranger);
        drop.claim(3, leaves[3], proof);
        _assertRecord(drop, 3, accounts[3], leaves[3], UNLOCK_AT);
    }

    function test_claim_timeChecksComeBeforeClaimAndProofChecks() public {
        bytes32[] memory bad = new bytes32[](1);
        bad[0] = bytes32(uint256(1));

        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH11.NotYetUnlocked.selector);
        drop.claim(0, bytes32(uint256(2)), bad);

        vm.warp(UNLOCK_AT);
        _claimAs(accounts[0], 0);

        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH11.DropExpired.selector);
        drop.claim(0, leaves[0], _proof(0)); // already claimed, but expiry is reported first
        vm.expectRevert(TimeLockMerkleDropH11.DropExpired.selector);
        drop.claim(1, bytes32(uint256(2)), bad); // invalid proof, but expiry is reported first
    }

    function test_claim_alreadyClaimedComesBeforeProofCheck() public {
        vm.warp(UNLOCK_AT);
        _claimAs(accounts[0], 0);
        bytes32[] memory bad = new bytes32[](1);
        bad[0] = bytes32(uint256(1));
        vm.expectRevert(TimeLockMerkleDropH11.AlreadyClaimed.selector);
        drop.claim(0, bytes32(uint256(2)), bad);
    }

    function test_claim_recordsStayReadableAfterExpiry() public {
        vm.warp(UNLOCK_AT + 123);
        _claimAs(accounts[7], 7);
        vm.warp(EXPIRES_AT + 365 days);
        _assertRecord(drop, 7, accounts[7], leaves[7], UNLOCK_AT + 123);
        assertTrue(drop.verifyLeaf(leaves[7], _proof(7)), "verifyLeaf ignores time");
    }

    function testFuzz_claim_revertsBeforeUnlock(uint256 timestamp, uint256 pick) public {
        timestamp = bound(timestamp, 0, UNLOCK_AT - 1);
        pick = bound(pick, 0, LEAF_COUNT - 1);
        vm.warp(timestamp);
        bytes32[] memory proof = _proof(pick);
        vm.expectRevert(TimeLockMerkleDropH11.NotYetUnlocked.selector);
        vm.prank(accounts[pick]);
        drop.claim(pick, leaves[pick], proof);
        assertFalse(drop.isClaimed(pick));
    }

    function testFuzz_claim_revertsAtOrAfterExpiry(uint256 timestamp, uint256 pick) public {
        timestamp = bound(timestamp, EXPIRES_AT, type(uint256).max);
        pick = bound(pick, 0, LEAF_COUNT - 1);
        vm.warp(timestamp);
        bytes32[] memory proof = _proof(pick);
        vm.expectRevert(TimeLockMerkleDropH11.DropExpired.selector);
        vm.prank(accounts[pick]);
        drop.claim(pick, leaves[pick], proof);
        assertFalse(drop.isClaimed(pick));
    }

    function testFuzz_claim_succeedsAnywhereInsideWindow(uint256 timestamp, uint256 pick, address claimant) public {
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        pick = bound(pick, 0, LEAF_COUNT - 1);
        vm.warp(timestamp);
        bytes32[] memory proof = _proof(pick);

        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH11.DropClaimed(11, pick, claimant, leaves[pick], uint64(timestamp));
        vm.prank(claimant);
        drop.claim(pick, leaves[pick], proof);
        assertEq(drop.isClaimed(pick), true);
        (address c, bytes32 l, uint64 t) = drop.claimRecord(pick);
        assertEq(c, claimant);
        assertEq(l, leaves[pick]);
        assertEq(uint256(t), timestamp);

        vm.expectRevert(TimeLockMerkleDropH11.AlreadyClaimed.selector);
        vm.prank(claimant);
        drop.claim(pick, leaves[pick], proof);
    }

    // ------------------------------------------------------------------ claim: proofs

    function test_claim_everyLeafOfTheTreeClaimsOnce() public {
        vm.warp(UNLOCK_AT + 1 hours);
        for (uint256 i; i < LEAF_COUNT; ++i) {
            assertFalse(drop.isClaimed(i));
            _claimAs(accounts[i], i);
            _assertRecord(drop, i, accounts[i], leaves[i], UNLOCK_AT + 1 hours);
        }
        assertEq(drop.claimedBitmapWord(0), (1 << LEAF_COUNT) - 1, "eleven flags packed in one word");
        assertEq(drop.totalSupply(), 0, "claims mint nothing");
    }

    function test_claim_invalidProofVariantsRevertAndChangeNothing() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory good = _proof(4);
        bytes32[] memory empty = new bytes32[](0);

        // wrong leaf, right proof
        vm.expectRevert(TimeLockMerkleDropH11.InvalidProof.selector);
        drop.claim(4, leaves[5], good);

        // right leaf, another leaf's proof
        vm.expectRevert(TimeLockMerkleDropH11.InvalidProof.selector);
        drop.claim(4, leaves[4], _proof(9));

        // right leaf, no proof
        vm.expectRevert(TimeLockMerkleDropH11.InvalidProof.selector);
        drop.claim(4, leaves[4], empty);

        // right leaf, truncated proof
        bytes32[] memory truncated = new bytes32[](good.length - 1);
        for (uint256 i; i < truncated.length; ++i) {
            truncated[i] = good[i];
        }
        vm.expectRevert(TimeLockMerkleDropH11.InvalidProof.selector);
        drop.claim(4, leaves[4], truncated);

        // right leaf, proof with one extra element
        bytes32[] memory extended = new bytes32[](good.length + 1);
        for (uint256 i; i < good.length; ++i) {
            extended[i] = good[i];
        }
        vm.expectRevert(TimeLockMerkleDropH11.InvalidProof.selector);
        drop.claim(4, leaves[4], extended);

        // right leaf, one proof element with a flipped bit
        bytes32[] memory flipped = _proof(4);
        flipped[0] = flipped[0] ^ bytes32(uint256(1));
        vm.expectRevert(TimeLockMerkleDropH11.InvalidProof.selector);
        drop.claim(4, leaves[4], flipped);

        // a proof for the production root does not work on another root and vice versa
        assertFalse(prod.verifyLeaf(leaves[4], good));
        vm.expectRevert(TimeLockMerkleDropH11.InvalidProof.selector);
        prod.claim(4, leaves[4], good);

        _assertRecord(drop, 4, address(0), bytes32(0), 0);
        assertEq(drop.claimedBitmapWord(0), 0);

        // and the index is still claimable with the right proof
        _claimAs(accounts[4], 4);
        _assertRecord(drop, 4, accounts[4], leaves[4], UNLOCK_AT);
    }

    function testFuzz_claim_randomLeafAndProofNeverPassProductionRoot(bytes32 leaf, bytes32[] memory proof) public {
        vm.assume(!(proof.length == 0 && leaf == PROD_ROOT));
        assertFalse(prod.verifyLeaf(leaf, proof));
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH11.InvalidProof.selector);
        prod.claim(0, leaf, proof);
        assertFalse(prod.isClaimed(0));
    }

    function testFuzz_verifyLeaf_matchesTreeMembership(uint256 seed, uint256 n, uint256 pick, uint256 timestamp)
        public
    {
        n = bound(n, 1, 40);
        pick = bound(pick, 0, n - 1);
        (bytes32[] memory l,) = _makeLeaves(n, seed);
        TimeLockMerkleDropH11 d = _deployWithRoot(OddTailMerkle.root(l));
        bytes32[] memory proof = OddTailMerkle.proof(l, pick);

        vm.warp(timestamp); // verifyLeaf does not depend on time
        assertTrue(d.verifyLeaf(l[pick], proof));
        assertFalse(d.verifyLeaf(keccak256(abi.encode(l[pick])), proof));
        assertFalse(prod.verifyLeaf(l[pick], proof));
    }

    function testFuzz_claim_anyTreeSizeAnyLeaf(uint256 seed, uint256 n, uint256 pick, uint256 timestamp) public {
        n = bound(n, 1, 40);
        pick = bound(pick, 0, n - 1);
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        (bytes32[] memory l, address[] memory a) = _makeLeaves(n, seed);
        TimeLockMerkleDropH11 d = _deployWithRoot(OddTailMerkle.root(l));

        vm.warp(timestamp);
        vm.prank(a[pick]);
        d.claim(pick, l[pick], OddTailMerkle.proof(l, pick));
        _assertRecord(d, pick, a[pick], l[pick], timestamp);
    }

    // ------------------------------------------------------------------ odd-tail fold

    function test_oddTail_trailingLeafIsCarriedUpNotDuplicated() public pure {
        // Five leaves: [0 1] [2 3] 4 -> [01 23] 4 -> root = H(H(01,23), 4). Leaf 4 never meets a copy of itself.
        (bytes32[] memory l,) = _makeLeaves(5, 1);
        bytes32 h01 = OddTailMerkle.hashPair(l[0], l[1]);
        bytes32 h23 = OddTailMerkle.hashPair(l[2], l[3]);
        bytes32 h0123 = OddTailMerkle.hashPair(h01, h23);
        assertEq(OddTailMerkle.root(l), OddTailMerkle.hashPair(h0123, l[4]));

        bytes32[] memory tailProof = OddTailMerkle.proof(l, 4);
        assertEq(tailProof.length, 1, "the tail's proof is one sibling long");
        assertEq(tailProof[0], h0123);
        assertEq(OddTailMerkle.proof(l, 0).length, 3);
    }

    function test_oddTail_everyLeafProvesForEveryTreeSize() public {
        for (uint256 n = 1; n <= 17; ++n) {
            (bytes32[] memory l, address[] memory a) = _makeLeaves(n, n);
            TimeLockMerkleDropH11 d = _deployWithRoot(OddTailMerkle.root(l));
            vm.warp(UNLOCK_AT + n);
            for (uint256 i; i < n; ++i) {
                bytes32[] memory proof = OddTailMerkle.proof(l, i);
                assertTrue(d.verifyLeaf(l[i], proof));
                vm.prank(a[i]);
                d.claim(i, l[i], proof);
                _assertRecord(d, i, a[i], l[i], UNLOCK_AT + n);
            }
        }
    }

    function test_oddTail_duplicatedTailTreeIsADifferentTree() public {
        vm.warp(UNLOCK_AT);
        // setUp's tree has 11 leaves, so leaf 10 is an odd tail.
        bytes32[] memory l = leaves;
        assertTrue(OddTailMerkle.rootDuplicatingTail(l) != testRoot, "duplicating the tail changes the root");

        bytes32[] memory duplicatedProof = OddTailMerkle.proofDuplicatingTail(l, 10);
        assertGt(duplicatedProof.length, _proof(10).length);
        assertEq(duplicatedProof[0], l[10], "that convention pairs the tail with itself");
        assertFalse(drop.verifyLeaf(l[10], duplicatedProof));
        vm.expectRevert(TimeLockMerkleDropH11.InvalidProof.selector);
        drop.claim(10, l[10], duplicatedProof);

        // A proof from the duplicated-tail tree fails for the other leaves too.
        vm.expectRevert(TimeLockMerkleDropH11.InvalidProof.selector);
        drop.claim(0, l[0], OddTailMerkle.proofDuplicatingTail(l, 0));
    }

    function testFuzz_oddTail_duplicatedTailRootDiffersWheneverALevelIsOdd(uint256 seed, uint256 n) public pure {
        n = bound(n, 1, 64);
        (bytes32[] memory l,) = _makeLeaves(n, seed);
        bool powerOfTwo = n & (n - 1) == 0;
        assertEq(OddTailMerkle.root(l) == OddTailMerkle.rootDuplicatingTail(l), powerOfTwo);
    }

    // ------------------------------------------------------------------ bitmap

    function test_bitmap_packs256IndexesPerWord() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = _proof(0);
        uint256[5] memory indexes = [uint256(0), 1, 255, 256, 511];
        for (uint256 i; i < indexes.length; ++i) {
            drop.claim(indexes[i], leaves[0], proof);
        }
        assertEq(drop.claimedBitmapWord(0), 1 | (1 << 1) | (1 << 255));
        assertEq(drop.claimedBitmapWord(1), 1 | (1 << 255));
        assertEq(drop.claimedBitmapWord(2), 0);
        assertFalse(drop.isClaimed(2));
        assertFalse(drop.isClaimed(254));
        assertFalse(drop.isClaimed(257));
        assertFalse(drop.isClaimed(512));
    }

    function test_bitmap_largestIndex() public {
        vm.warp(UNLOCK_AT);
        uint256 index = type(uint256).max;
        drop.claim(index, leaves[0], _proof(0));
        assertTrue(drop.isClaimed(index));
        assertFalse(drop.isClaimed(index - 1));
        assertEq(drop.claimedBitmapWord(type(uint256).max >> 8), 1 << 255);
        vm.expectRevert(TimeLockMerkleDropH11.AlreadyClaimed.selector);
        drop.claim(index, leaves[0], _proof(0));
    }

    function testFuzz_bitmap_claimSetsExactlyOneBit(uint256 index, uint256 other) public {
        vm.assume(other != index);
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = _proof(1);
        drop.claim(index, leaves[1], proof);

        assertTrue(drop.isClaimed(index));
        assertFalse(drop.isClaimed(other));
        assertEq(drop.claimedBitmapWord(index >> 8), 1 << (index & 0xff));
        (address c,,) = drop.claimRecord(other);
        assertEq(c, address(0));

        drop.claim(other, leaves[1], proof);
        assertTrue(drop.isClaimed(index));
        assertTrue(drop.isClaimed(other));
    }

    // ------------------------------------------------------------------ what a claim does not prove

    /// @dev Specified behaviour, pinned so nobody mistakes it for an accident: the contract checks the leaf
    /// against the root and nothing else, so one valid (leaf, proof) pair is accepted for any unclaimed
    /// index and from any caller. Consumers match `leaf` to the index and claimant off chain (see README).
    function test_property_leafIsNotBoundToIndexOrCaller() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = _proof(2);
        vm.prank(stranger);
        drop.claim(9, leaves[2], proof);
        _assertRecord(drop, 9, stranger, leaves[2], UNLOCK_AT);

        // The index that leaf was built for is still open to its account.
        _claimAs(accounts[2], 2);
        _assertRecord(drop, 2, accounts[2], leaves[2], UNLOCK_AT);
    }

    /// @dev Also specified behaviour: `MerkleProof.verify` accepts the root itself with an empty proof, and
    /// any inner node with the rest of its path. This is the one claim that can be made against the
    /// unmodified production contract without knowing its leaves.
    function test_property_rootWithEmptyProofVerifiesOnProduction() public {
        bytes32[] memory empty = new bytes32[](0);
        assertTrue(prod.verifyLeaf(PROD_ROOT, empty));

        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH11.NotYetUnlocked.selector);
        prod.claim(0, PROD_ROOT, empty);

        vm.warp(UNLOCK_AT);
        vm.prank(stranger);
        prod.claim(0, PROD_ROOT, empty);
        _assertRecord(prod, 0, stranger, PROD_ROOT, UNLOCK_AT);

        vm.warp(EXPIRES_AT - 1);
        prod.claim(1, PROD_ROOT, empty);
        vm.expectRevert(TimeLockMerkleDropH11.AlreadyClaimed.selector);
        prod.claim(1, PROD_ROOT, empty);

        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH11.DropExpired.selector);
        prod.claim(2, PROD_ROOT, empty);
    }

    function test_property_innerNodeVerifiesWithShorterProof() public view {
        bytes32[] memory full = _proof(0);
        bytes32 inner = OddTailMerkle.hashPair(leaves[0], full[0]);
        bytes32[] memory rest = new bytes32[](full.length - 1);
        for (uint256 i; i < rest.length; ++i) {
            rest[i] = full[i + 1];
        }
        assertTrue(drop.verifyLeaf(inner, rest));
    }

    // ------------------------------------------------------------------ ETH and the sweep

    function test_claim_isNotPayable() public {
        vm.warp(UNLOCK_AT);
        vm.deal(accounts[0], 1 ether);
        bytes memory data = abi.encodeCall(drop.claim, (0, leaves[0], _proof(0)));
        vm.prank(accounts[0]);
        (bool ok,) = address(drop).call{value: 1}(data);
        assertFalse(ok, "claim takes no fee and refuses ETH");
        assertFalse(drop.isClaimed(0));
    }

    function test_receive_acceptsEthAndEmits() public {
        vm.deal(stranger, 3 ether);
        vm.expectEmit(true, true, true, true, address(prod));
        emit TimeLockMerkleDropH11.Funded(stranger, 2 ether);
        vm.prank(stranger);
        (bool ok,) = address(prod).call{value: 2 ether}("");
        assertTrue(ok);
        assertEq(address(prod).balance, 2 ether);
    }

    function test_unknownSelectorReverts() public {
        (bool ok,) = address(prod).call(abi.encodeWithSignature("pause()"));
        assertFalse(ok);
        (ok,) = address(prod).call(abi.encodeWithSignature("transferOwnership(address)", stranger));
        assertFalse(ok);
        (ok,) = address(prod).call(abi.encodeWithSignature("renounceOwnership()"));
        assertFalse(ok);
        (ok,) = address(prod).call(abi.encodeWithSignature("mint(address,uint256)", stranger, 1));
        assertFalse(ok);
        (ok,) = address(prod).call{value: 1}(hex"deadbeef");
        assertFalse(ok);
    }

    function test_claim_doesNotMoveEth() public {
        vm.deal(address(drop), 5 ether);
        vm.warp(UNLOCK_AT);
        _claimAs(accounts[0], 0);
        assertEq(address(drop).balance, 5 ether);
        assertEq(accounts[0].balance, 0);
    }

    function test_sweep_revertsOneSecondBeforeExpiry() public {
        vm.deal(address(prod), 1 ether);
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH11.NotExpired.selector);
        vm.prank(OWNER);
        prod.sweepAfterExpiry(treasury);
        assertEq(address(prod).balance, 1 ether);
    }

    function test_sweep_succeedsExactlyAtExpiry() public {
        vm.deal(address(prod), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.expectEmit(true, true, true, true, address(prod));
        emit TimeLockMerkleDropH11.SweptAfterExpiry(treasury, 1 ether);
        vm.prank(OWNER);
        prod.sweepAfterExpiry(treasury);
        assertEq(address(prod).balance, 0);
        assertEq(treasury.balance, 1 ether);
    }

    function test_sweep_onlyOwner() public {
        vm.deal(address(prod), 1 ether);
        vm.warp(EXPIRES_AT + 1);
        vm.expectRevert(TimeLockMerkleDropH11.NotOwner.selector);
        vm.prank(stranger);
        prod.sweepAfterExpiry(payable(stranger));
        // The account that deployed the contract has no power either.
        vm.expectRevert(TimeLockMerkleDropH11.NotOwner.selector);
        prod.sweepAfterExpiry(treasury);
        assertEq(address(prod).balance, 1 ether);
    }

    function test_sweep_rejectsZeroAndSelfRecipient() public {
        vm.deal(address(prod), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.startPrank(OWNER);
        vm.expectRevert(TimeLockMerkleDropH11.InvalidRecipient.selector);
        prod.sweepAfterExpiry(payable(address(0)));
        vm.expectRevert(TimeLockMerkleDropH11.InvalidRecipient.selector);
        prod.sweepAfterExpiry(payable(address(prod)));
        vm.stopPrank();
        assertEq(address(prod).balance, 1 ether);
    }

    function test_sweep_revertsWhenRecipientRefusesAndCanBeRetried() public {
        vm.deal(address(prod), 1 ether);
        vm.warp(EXPIRES_AT);
        address payable refuser = payable(address(new RejectsEth()));
        vm.expectRevert(TimeLockMerkleDropH11.SweepFailed.selector);
        vm.prank(OWNER);
        prod.sweepAfterExpiry(refuser);
        assertEq(address(prod).balance, 1 ether);

        vm.prank(OWNER);
        prod.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 1 ether);
    }

    function test_sweep_emptyBalanceAndRepeatSweeps() public {
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        prod.sweepAfterExpiry(treasury); // nothing to send
        assertEq(treasury.balance, 0);

        // ETH that arrives after expiry can be swept as well.
        vm.deal(address(this), 2 ether);
        (bool ok,) = address(prod).call{value: 2 ether}("");
        assertTrue(ok);
        vm.prank(OWNER);
        prod.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 2 ether);
        assertEq(address(prod).balance, 0);
    }

    function test_sweep_leavesClaimRecordsIntact() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(UNLOCK_AT);
        _claimAs(accounts[6], 6);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        _assertRecord(drop, 6, accounts[6], leaves[6], UNLOCK_AT);
        assertEq(treasury.balance, 1 ether);
    }

    function test_sweep_reentrancyIsBlockedByTheGuard() public {
        // Put a contract at the owner's address so the re-entering call passes the owner check and
        // reaches the guard.
        vm.etch(OWNER, address(new ReenteringOwner()).code);
        ReenteringOwner reenteringOwner = ReenteringOwner(payable(OWNER));
        vm.deal(address(prod), 4 ether);
        vm.warp(EXPIRES_AT);

        reenteringOwner.sweep(prod);

        assertEq(reenteringOwner.reentries(), 1);
        assertEq(reenteringOwner.reentryError(), ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        assertEq(OWNER.balance, 4 ether, "paid exactly once");
        assertEq(address(prod).balance, 0);
    }

    function testFuzz_sweep_gating(uint256 timestamp, address caller, uint96 amount) public {
        vm.deal(address(prod), amount);
        vm.warp(timestamp);

        if (caller != OWNER) {
            vm.expectRevert(TimeLockMerkleDropH11.NotOwner.selector);
            vm.prank(caller);
            prod.sweepAfterExpiry(treasury);
            assertEq(address(prod).balance, amount);
        }

        if (timestamp < EXPIRES_AT) {
            vm.expectRevert(TimeLockMerkleDropH11.NotExpired.selector);
            vm.prank(OWNER);
            prod.sweepAfterExpiry(treasury);
            assertEq(address(prod).balance, amount);
            assertEq(treasury.balance, 0);
        } else {
            vm.prank(OWNER);
            prod.sweepAfterExpiry(treasury);
            assertEq(address(prod).balance, 0);
            assertEq(treasury.balance, amount);
        }
    }
}
