// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimeLockMerkleDropH11} from "../src/TimeLockMerkleDropH11.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {OddTailMerkle} from "./utils/OddTailMerkle.sol";

contract ModelRefuser {
    receive() external payable {
        revert("no");
    }
}

/// @dev Returns what it is paid, in the same call.
contract ModelBouncer {
    receive() external payable {
        (bool ok,) = msg.sender.call{value: msg.value}("");
        require(ok);
    }
}

/// @dev Keeps what it is paid and tries to be paid again.
contract ModelReenterer {
    bool public paidTwice;

    receive() external payable {
        (bool ok,) = msg.sender.call(abi.encodeCall(TimeLockMerkleDropH11.sweepAfterExpiry, (payable(address(this)))));
        if (ok) paidTwice = true;
    }
}

/// @notice Drives the drop from several accounts in random order and predicts, before every call, exactly
/// how it must end: success, or which error. Validity of a proof is known from how it was made and is never
/// recomputed with the verifier under test.
contract DropModelHandler is DropFixture {
    uint256 internal constant LEAF_COUNT = 7;
    uint256 internal constant INDEX_COUNT = 12;
    bytes4 internal constant SUCCESS = bytes4(0);

    struct Record {
        address claimant;
        bytes32 leaf;
        uint256 at;
    }

    TimeLockMerkleDropH11 public drop;
    uint256 public time = UNLOCK_AT - 2 hours;

    /// @dev Every (node, rest of path) pair of the tree: the leaves, the inner nodes and the root with an
    /// empty proof. `claim` takes a bare hash, so all of them are things a caller can send.
    bytes32[] internal nodes;
    bytes32[][] internal paths;

    address[5] internal actors;
    address payable[4] internal sinks;
    address payable internal refuser = payable(address(new ModelRefuser()));
    address payable internal bouncer = payable(address(new ModelBouncer()));
    ModelReenterer public reenterer = new ModelReenterer();

    mapping(uint256 index => bool) internal indexTaken;
    mapping(bytes32 leaf => bool) internal leafTaken;
    mapping(uint256 index => Record) internal records;
    uint256 public recordCount;

    uint256 public ethIn;
    uint256 public ethKeptByRecipients;

    /// @dev The first call that did not end as predicted, if any.
    string public mismatch;
    mapping(bytes4 outcome => uint256) public claimOutcomes;
    mapping(bytes4 outcome => uint256) public sweepOutcomes;

    constructor() {
        (bytes32[] memory leaves,) = _makeLeaves(LEAF_COUNT, 0x30de1);
        drop = _deployWithRoot(OddTailMerkle.root(leaves));
        for (uint256 i; i < LEAF_COUNT; ++i) {
            bytes32[] memory full = OddTailMerkle.proof(leaves, i);
            bytes32 node = leaves[i];
            for (uint256 skip; skip <= full.length; ++skip) {
                bytes32[] memory rest = new bytes32[](full.length - skip);
                for (uint256 j; j < rest.length; ++j) {
                    rest[j] = full[skip + j];
                }
                nodes.push(node);
                paths.push(rest);
                if (skip < full.length) node = OddTailMerkle.hashPair(node, full[skip]);
            }
        }
        for (uint256 i; i < 4; ++i) {
            actors[i] = address(uint160(uint256(keccak256(abi.encode("model actor", i)))));
        }
        actors[4] = OWNER; // the owner has no privilege in a claim
        sinks[0] = payable(address(uint160(uint256(keccak256("model sink 0")))));
        sinks[1] = payable(address(uint160(uint256(keccak256("model sink 1")))));
        sinks[2] = payable(address(reenterer));
        sinks[3] = payable(OWNER);
    }

    // ------------------------------------------------------------------ actions

    /// @dev Time only moves forward: usually by minutes, sometimes onto the next boundary second.
    function passTime(uint256 step) external {
        if (step % 5 == 0) {
            if (time < UNLOCK_AT - 1) time = UNLOCK_AT - 1;
            else if (time < UNLOCK_AT) time = UNLOCK_AT;
            else if (time < EXPIRES_AT - 1) time = EXPIRES_AT - 1;
            else if (time < EXPIRES_AT) time = EXPIRES_AT;
            else time += 1;
        } else {
            time += bound(step, 1, 90 minutes);
        }
        vm.warp(time);
        if (drop.isWindowOpen() != (time >= UNLOCK_AT && time < EXPIRES_AT)) mismatch = "isWindowOpen";
    }

    function claim(uint256 actorSeed, uint256 indexSeed, uint256 nodeSeed, uint256 tamperSeed) external {
        vm.warp(time);
        address actor = actors[actorSeed % actors.length];
        uint256 index = indexAt(indexSeed % INDEX_COUNT);
        uint256 pick = nodeSeed % nodes.length;
        bytes32 leaf = nodes[pick];
        bytes32[] memory proof = paths[pick];

        bool valid = proof.length != 0; // the root with no proof is refused
        if (tamperSeed % 6 == 0) {
            valid = false;
            leaf ^= bytes32(uint256(1) << (tamperSeed >> 248));
        } else if (tamperSeed % 6 == 1 && proof.length != 0) {
            valid = false;
            proof[(tamperSeed >> 8) % proof.length] ^= bytes32(uint256(1) << (tamperSeed >> 248));
        }

        bytes4 expected = SUCCESS;
        if (time < UNLOCK_AT) expected = TimeLockMerkleDropH11.NotYetUnlocked.selector;
        else if (time >= EXPIRES_AT) expected = TimeLockMerkleDropH11.DropExpired.selector;
        else if (indexTaken[index]) expected = TimeLockMerkleDropH11.AlreadyClaimed.selector;
        else if (!valid) expected = TimeLockMerkleDropH11.InvalidProof.selector;
        else if (leafTaken[leaf]) expected = TimeLockMerkleDropH11.LeafAlreadyClaimed.selector;

        vm.prank(actor);
        (bool ok, bytes memory answer) = address(drop).call(abi.encodeCall(drop.claim, (index, leaf, proof)));
        _compare("claim", expected, ok, answer);
        ++claimOutcomes[expected];

        if (ok) {
            indexTaken[index] = true;
            leafTaken[leaf] = true;
            records[index] = Record(actor, leaf, time);
            ++recordCount;
        }
    }

    function fund(uint256 actorSeed, uint256 amount) external {
        vm.warp(time);
        address actor = actors[actorSeed % 4];
        amount = bound(amount, 0, 5 ether);
        vm.deal(actor, amount);
        vm.prank(actor);
        (bool ok, bytes memory answer) = address(drop).call{value: amount}("");
        _compare("fund", SUCCESS, ok, answer);
        ethIn += amount;
    }

    /// @dev ETH that arrives without a call, as block rewards or a self-destructing contract deliver it.
    function forceEth(uint256 amount) external {
        amount = bound(amount, 0, 1 ether);
        vm.deal(address(drop), address(drop).balance + amount);
        ethIn += amount;
    }

    function sweep(uint256 callerSeed, uint256 recipientSeed) external {
        vm.warp(time);
        address caller = callerSeed % 3 == 0 ? actors[(callerSeed >> 8) % 4] : OWNER;
        uint256 kind = recipientSeed % 8;
        address payable to;
        if (kind < 4) to = sinks[kind];
        else if (kind == 4) to = refuser;
        else if (kind == 5) to = bouncer;
        else if (kind == 6) to = payable(address(drop));
        else to = payable(address(0));

        bytes4 expected = SUCCESS;
        if (caller != OWNER) expected = TimeLockMerkleDropH11.NotOwner.selector;
        else if (time < EXPIRES_AT) expected = TimeLockMerkleDropH11.NotExpired.selector;
        else if (kind >= 6) expected = TimeLockMerkleDropH11.InvalidRecipient.selector;
        else if (kind == 4) expected = TimeLockMerkleDropH11.SweepFailed.selector;

        uint256 held = address(drop).balance;
        uint256 had = to.balance;
        vm.prank(caller);
        (bool ok, bytes memory answer) = address(drop).call(abi.encodeCall(drop.sweepAfterExpiry, (to)));
        _compare("sweep", expected, ok, answer);
        ++sweepOutcomes[expected];

        if (ok && kind < 4) {
            if (to.balance != had + held) mismatch = "sweep paid something other than the whole balance";
            if (address(drop).balance != 0) mismatch = "sweep left ETH behind";
            ethKeptByRecipients += held;
        } else if (address(drop).balance != held) {
            mismatch = "ETH moved in a sweep that kept or returned it";
        }
    }

    function _compare(string memory action, bytes4 expected, bool ok, bytes memory answer) private {
        bool same = expected == SUCCESS
            ? ok && answer.length == 0
            : !ok && keccak256(answer) == keccak256(abi.encodePacked(expected));
        if (!same && bytes(mismatch).length == 0) {
            mismatch = string.concat(action, " expected ", vm.toString(abi.encodePacked(expected)), " got ");
            mismatch = string.concat(mismatch, ok ? "success " : "revert ", vm.toString(answer));
        }
    }

    // ------------------------------------------------------------------ what the invariants read

    /// @dev A few indexes, so they collide, on both sides of bitmap word edges and at the very end.
    function indexAt(uint256 i) public pure returns (uint256) {
        uint256[INDEX_COUNT] memory all =
            [uint256(0), 1, 2, 254, 255, 256, 257, 511, 512, 1 << 255, type(uint256).max - 1, type(uint256).max];
        return all[i];
    }

    function indexCount() external pure returns (uint256) {
        return INDEX_COUNT;
    }

    function nodeCount() external view returns (uint256) {
        return nodes.length;
    }

    function nodeAt(uint256 i) external view returns (bytes32, bool) {
        return (nodes[i], leafTaken[nodes[i]]);
    }

    function recordAt(uint256 index) external view returns (Record memory, bool) {
        return (records[index], indexTaken[index]);
    }

    function sinkTotal() external view returns (uint256 total) {
        for (uint256 i; i < sinks.length; ++i) {
            total += sinks[i].balance;
        }
    }

    function strayTotal() external view returns (uint256 total) {
        for (uint256 i; i < 4; ++i) {
            total += actors[i].balance;
        }
        total += refuser.balance + bouncer.balance;
    }
}

contract TimeLockMerkleDropH11ModelTest is DropFixture {
    DropModelHandler internal handler;
    TimeLockMerkleDropH11 internal drop;

    function setUp() public {
        handler = new DropModelHandler();
        drop = handler.drop();
        bytes4[] memory selectors = new bytes4[](7);
        selectors[0] = DropModelHandler.passTime.selector;
        // claims are the largest input space, so they get the most turns
        selectors[1] = DropModelHandler.claim.selector;
        selectors[2] = DropModelHandler.claim.selector;
        selectors[3] = DropModelHandler.claim.selector;
        selectors[4] = DropModelHandler.fund.selector;
        selectors[5] = DropModelHandler.forceEth.selector;
        selectors[6] = DropModelHandler.sweep.selector;
        targetContract(address(handler));
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    /// @dev Every call ended exactly as the brief says: the right success or the right error.
    /// forge-config: default.invariant.runs = 256
    function invariant_everyCallEndsAsPredicted() public view {
        _checkOutcomes();
    }

    /// @dev Contract state equals the model's, on every index the handler uses and on neighbours it never does.
    /// forge-config: default.invariant.runs = 256
    function invariant_recordsBitmapAndLeavesMatchTheModel() public view {
        _checkRecords();
    }

    /// @dev No wei is created, lost or paid to anyone but the owner's chosen recipient, and none leaves
    /// before expiry.
    /// forge-config: default.invariant.runs = 256
    function invariant_everyWeiIsAccountedFor() public view {
        _checkEth();
    }

    function _checkOutcomes() internal view {
        assertEq(handler.mismatch(), "", "a call did not end as predicted");
        assertFalse(handler.reenterer().paidTwice());
    }

    function _checkRecords() internal view {
        uint256 flagged;
        for (uint256 i; i < handler.indexCount(); ++i) {
            uint256 index = handler.indexAt(i);
            (DropModelHandler.Record memory expected, bool taken) = handler.recordAt(index);
            (address claimant, bytes32 leaf, uint64 at) = drop.claimRecord(index);
            assertEq(drop.isClaimed(index), taken);
            assertEq((drop.claimedBitmapWord(index >> 8) >> (index & 0xff)) & 1, taken ? 1 : 0);
            assertEq(claimant, expected.claimant);
            assertEq(leaf, expected.leaf);
            assertEq(uint256(at), expected.at);
            if (taken) {
                ++flagged;
                assertTrue(drop.isLeafClaimed(leaf));
                assertTrue(at >= UNLOCK_AT && at < EXPIRES_AT, "recorded outside the window");
            }
        }
        assertEq(flagged, handler.recordCount());

        // Nothing else is set in any word the handler can reach: 0, 1, 2, that of 2^255 and the last.
        uint256 bits = _ones(drop.claimedBitmapWord(0)) + _ones(drop.claimedBitmapWord(1))
            + _ones(drop.claimedBitmapWord(2)) + _ones(drop.claimedBitmapWord((1 << 255) >> 8))
            + _ones(drop.claimedBitmapWord(type(uint256).max >> 8));
        assertEq(bits, flagged, "a flag was set for an index nobody claimed");

        for (uint256 i; i < handler.nodeCount(); ++i) {
            (bytes32 node, bool taken) = handler.nodeAt(i);
            assertEq(drop.isLeafClaimed(node), taken);
        }
        assertFalse(drop.isLeafClaimed(drop.MERKLE_ROOT()));
    }

    function _checkEth() internal view {
        assertEq(address(drop).balance + handler.ethKeptByRecipients(), handler.ethIn());
        assertEq(handler.sinkTotal(), handler.ethKeptByRecipients());
        assertEq(handler.strayTotal(), 0, "ETH reached an account the owner did not sweep to");
        if (handler.time() < EXPIRES_AT) assertEq(address(drop).balance, handler.ethIn(), "ETH left before expiry");
    }

    function _ones(uint256 word) internal pure returns (uint256 n) {
        for (; word != 0; word &= word - 1) {
            ++n;
        }
    }

    /// @dev Shows the invariants above are not vacuous: a fixed pseudo-random run of the same handler sees
    /// every outcome `claim` and `sweepAfterExpiry` can have, and the properties hold at its end.
    function test_model_reachesEveryOutcome() public {
        for (uint256 i; i < 1_200; ++i) {
            uint256 r = uint256(keccak256(abi.encode("model run", i)));
            uint256 a = uint256(keccak256(abi.encode(r, "a")));
            uint256 b = uint256(keccak256(abi.encode(r, "b")));
            uint256 action = r % 40;
            if (action == 0) handler.passTime(a);
            else if (action < 28) handler.claim(r >> 8, a, b, uint256(keccak256(abi.encode(r, "c"))));
            else if (action < 30) handler.fund(a, b);
            else if (action < 32) handler.forceEth(a);
            else handler.sweep(a, b);
        }
        _checkOutcomes();
        _checkRecords();
        _checkEth();

        assertGt(handler.claimOutcomes(bytes4(0)), 0, "claimed");
        assertGt(handler.claimOutcomes(TimeLockMerkleDropH11.NotYetUnlocked.selector), 0, "too early");
        assertGt(handler.claimOutcomes(TimeLockMerkleDropH11.DropExpired.selector), 0, "too late");
        assertGt(handler.claimOutcomes(TimeLockMerkleDropH11.AlreadyClaimed.selector), 0, "index taken");
        assertGt(handler.claimOutcomes(TimeLockMerkleDropH11.InvalidProof.selector), 0, "bad proof");
        assertGt(handler.claimOutcomes(TimeLockMerkleDropH11.LeafAlreadyClaimed.selector), 0, "leaf taken");
        assertGt(handler.sweepOutcomes(bytes4(0)), 0, "swept");
        assertGt(handler.sweepOutcomes(TimeLockMerkleDropH11.NotOwner.selector), 0, "stranger");
        assertGt(handler.sweepOutcomes(TimeLockMerkleDropH11.NotExpired.selector), 0, "sweep too early");
        assertGt(handler.sweepOutcomes(TimeLockMerkleDropH11.InvalidRecipient.selector), 0, "bad recipient");
        assertGt(handler.sweepOutcomes(TimeLockMerkleDropH11.SweepFailed.selector), 0, "refused");
        assertGt(handler.ethKeptByRecipients(), 0, "ETH was swept");
    }
}
