// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimeLockMerkleDropH11} from "../src/TimeLockMerkleDropH11.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {OddTailMerkle} from "./utils/OddTailMerkle.sol";

/// @dev Drives the drop with random claims, funding, sweeps and time steps, and keeps its own books.
contract DropHandler is DropFixture {
    uint256 internal constant LEAF_COUNT = 13;

    TimeLockMerkleDropH11 public drop;
    bytes32[] internal leaves;
    address[] internal accounts;

    uint256 public currentTime = UNLOCK_AT - 2 hours;
    uint256 public funded;
    uint256 public swept;
    uint256 public claims;
    bool public sweptBeforeExpiry;
    bool public sweptByStranger;
    bool public claimedOutsideWindow;
    bool public claimedTwice;
    bool public invalidProofAccepted;

    mapping(uint256 index => bool) public ghostClaimed;
    mapping(uint256 index => address) public ghostClaimant;
    mapping(uint256 index => uint256) public ghostClaimedAt;

    address payable public immutable treasury = payable(address(uint160(uint256(keccak256("handler treasury")))));

    constructor() {
        (bytes32[] memory l, address[] memory a) = _makeLeaves(LEAF_COUNT, 0xfeed);
        for (uint256 i; i < LEAF_COUNT; ++i) {
            leaves.push(l[i]);
            accounts.push(a[i]);
        }
        drop = _deployWithRoot(OddTailMerkle.root(l));
        vm.warp(currentTime);
    }

    function leafCount() external pure returns (uint256) {
        return LEAF_COUNT;
    }

    function leafAt(uint256 index) external view returns (bytes32) {
        return leaves[index];
    }

    function stepTime(uint256 step) external {
        currentTime += bound(step, 1, 6 hours);
        vm.warp(currentTime);
    }

    function claimValid(uint256 pick) external {
        vm.warp(currentTime);
        pick = bound(pick, 0, LEAF_COUNT - 1);
        bytes32[] memory proof = OddTailMerkle.proof(leaves, pick);
        vm.prank(accounts[pick]);
        try drop.claim(pick, leaves[pick], proof) {
            if (currentTime < UNLOCK_AT || currentTime >= EXPIRES_AT) claimedOutsideWindow = true;
            if (ghostClaimed[pick]) claimedTwice = true;
            ghostClaimed[pick] = true;
            ghostClaimant[pick] = accounts[pick];
            ghostClaimedAt[pick] = currentTime;
            ++claims;
        } catch {}
    }

    function claimInvalid(uint256 index, bytes32 leaf, bytes32 sibling) external {
        vm.warp(currentTime);
        index = bound(index, LEAF_COUNT, type(uint256).max);
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = sibling;
        try drop.claim(index, leaf, proof) {
            invalidProofAccepted = true;
        } catch {}
    }

    function fund(uint256 amount) external {
        vm.warp(currentTime);
        amount = bound(amount, 0, 10 ether);
        vm.deal(address(this), amount);
        (bool ok,) = address(drop).call{value: amount}("");
        if (ok) funded += amount;
    }

    function sweepAsOwner() external {
        vm.warp(currentTime);
        uint256 balance = address(drop).balance;
        vm.prank(OWNER);
        try drop.sweepAfterExpiry(treasury) {
            if (currentTime < EXPIRES_AT) sweptBeforeExpiry = true;
            swept += balance;
        } catch {}
    }

    function sweepAsStranger(address caller) external {
        vm.warp(currentTime);
        if (caller == OWNER) return;
        uint256 balance = address(drop).balance;
        vm.prank(caller);
        try drop.sweepAfterExpiry(payable(caller)) {
            sweptByStranger = true;
            swept += balance;
        } catch {}
    }
}

contract TimeLockMerkleDropH11InvariantTest is DropFixture {
    DropHandler internal handler;
    TimeLockMerkleDropH11 internal drop;

    function setUp() public {
        handler = new DropHandler();
        drop = handler.drop();
        targetContract(address(handler));
        bytes4[] memory selectors = new bytes4[](6);
        selectors[0] = DropHandler.stepTime.selector;
        selectors[1] = DropHandler.claimValid.selector;
        selectors[2] = DropHandler.claimInvalid.selector;
        selectors[3] = DropHandler.fund.selector;
        selectors[4] = DropHandler.sweepAsOwner.selector;
        selectors[5] = DropHandler.sweepAsStranger.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    /// @dev ETH only ever leaves through the owner's sweep after expiry, and all of it is accounted for.
    function invariant_ethIsConserved() public view {
        assertEq(address(drop).balance, handler.funded() - handler.swept());
        assertEq(handler.treasury().balance, handler.swept());
        assertFalse(handler.sweptBeforeExpiry());
        assertFalse(handler.sweptByStranger());
    }

    function invariant_claimsOnlyInsideWindowOncePerIndexWithValidProof() public view {
        assertFalse(handler.claimedOutsideWindow());
        assertFalse(handler.claimedTwice());
        assertFalse(handler.invalidProofAccepted());
    }

    function invariant_recordsMatchTheBooks() public view {
        uint256 n = handler.leafCount();
        uint256 expectedWord;
        uint256 count;
        for (uint256 i; i < n; ++i) {
            (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(i);
            assertEq(drop.isClaimed(i), handler.ghostClaimed(i));
            assertEq(claimant, handler.ghostClaimant(i));
            assertEq(uint256(claimedAt), handler.ghostClaimedAt(i));
            if (handler.ghostClaimed(i)) {
                assertEq(leaf, handler.leafAt(i));
                assertGe(uint256(claimedAt), UNLOCK_AT);
                assertLt(uint256(claimedAt), EXPIRES_AT);
                expectedWord |= 1 << i;
                ++count;
            } else {
                assertEq(leaf, bytes32(0));
            }
        }
        assertEq(drop.claimedBitmapWord(0), expectedWord);
        assertEq(count, handler.claims());
    }

    function invariant_neverAToken() public view {
        assertEq(drop.totalSupply(), 0);
        assertEq(drop.symbol(), "TLMD11");
        assertEq(drop.owner(), OWNER);
    }
}
