// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title TimeLockMerkleDropH11
/// @notice Hour 11 of 24 of the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
/// "Hour 11 - Odd-Tail Merkle Fold: No Trailing Leaf Ever Duplicated".
/// @dev A non-token claim vault. A claim moves no value: it records, once per index, once per leaf and only
/// inside the 24-hour window, that `msg.sender` presented a leaf that proves against `MERKLE_ROOT` through a
/// non-empty proof. Nothing here can be paused, upgraded or reconfigured, no token is minted and no fee is
/// taken. The only privileged action is the owner's sweep of any native ETH the contract holds, and only
/// once the drop has expired.
///
/// The leaf is supplied by the caller and is checked with OpenZeppelin's `MerkleProof.verify` exactly as
/// the drop was specified. The contract does not know how leaves were built, so it cannot tie a leaf to an
/// index or to a claimant. See the README, "What a claim does and does not prove".
contract TimeLockMerkleDropH11 is ReentrancyGuard {
    /// @notice Which hour of the 24-hour series this drop is.
    uint8 public constant DROP_HOUR = 11;

    /// @notice First second at which a claim is accepted: 2026-12-31T04:00:00Z.
    uint256 public constant UNLOCK_AT = 1_798_689_600;

    /// @notice First second at which a claim is refused again: 2027-01-01T04:00:00Z, 86400 s after unlock.
    uint256 public constant EXPIRES_AT = 1_798_776_000;

    /// @notice Root every claimed leaf must prove against.
    bytes32 public constant MERKLE_ROOT = 0xf75b3251e8ff9ec54892e1ad8b7e55ee0d4a084c62b66999cd003db3fac6101a;

    /// @dev The launch's owner. Fixed in the bytecode because the contract takes no constructor argument
    /// and the deployer (a factory) must never own it. It cannot be transferred or renounced.
    address private constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    struct ClaimRecord {
        address claimant;
        uint64 claimedAt;
        bytes32 leaf;
    }

    /// @dev Bit `index % 256` of word `index / 256` is set once `index` is claimed.
    mapping(uint256 wordIndex => uint256 word) private _claimedBitmap;

    mapping(uint256 index => ClaimRecord record) private _records;

    /// @dev Set once a leaf has been recorded, so one (leaf, proof) pair yields at most one claim.
    mapping(bytes32 leaf => bool used) private _leafClaimed;

    /// @notice Emitted once for every claimed index.
    event DropClaimed(
        uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt
    );

    /// @notice Emitted when the contract receives native ETH through a plain transfer.
    event Funded(address indexed from, uint256 amount);

    /// @notice Emitted when the owner sweeps the native ETH balance after expiry.
    event SweptAfterExpiry(address indexed to, uint256 amount);

    /// @notice The claim window has not opened: `block.timestamp < UNLOCK_AT`.
    error NotYetUnlocked();

    /// @notice The claim window has closed: `block.timestamp >= EXPIRES_AT`.
    error DropExpired();

    /// @notice This index has already been claimed.
    error AlreadyClaimed();

    /// @notice The proof is empty, or the leaf does not prove against `MERKLE_ROOT` with the proof given.
    error InvalidProof();

    /// @notice This leaf has already been recorded under an index; a leaf is accepted once.
    error LeafAlreadyClaimed();

    /// @notice The caller is not the owner.
    error NotOwner();

    /// @notice The sweep was called before `EXPIRES_AT`.
    error NotExpired();

    /// @notice The sweep recipient is the zero address or this contract.
    error InvalidRecipient();

    /// @notice The sweep recipient refused the ETH.
    error SweepFailed();

    /// @notice Accepts optional native ETH. It is not needed to claim and is not paid out by a claim; the
    /// owner can sweep it after expiry and nobody can move it before.
    receive() external payable {
        emit Funded(msg.sender, msg.value);
    }

    /// @notice Records a claim of `index` by the caller for a leaf that proves against `MERKLE_ROOT`.
    /// @param index The index to mark claimed. Each index can be claimed once.
    /// @param leaf The leaf hash, as it appears in the tree. Each leaf can be claimed once.
    /// @param proof The sibling hashes from the leaf up to the root (sorted-pair keccak256). Never empty:
    /// with no sibling the "leaf" that verifies is `MERKLE_ROOT` itself, a public constant.
    function claim(uint256 index, bytes32 leaf, bytes32[] calldata proof) external {
        if (block.timestamp < UNLOCK_AT) revert NotYetUnlocked();
        if (block.timestamp >= EXPIRES_AT) revert DropExpired();

        uint256 wordIndex = index >> 8;
        uint256 mask = 1 << (index & 0xff);
        uint256 word = _claimedBitmap[wordIndex];
        if (word & mask != 0) revert AlreadyClaimed();

        if (proof.length == 0) revert InvalidProof();
        if (!MerkleProof.verify(proof, MERKLE_ROOT, leaf)) revert InvalidProof();
        if (_leafClaimed[leaf]) revert LeafAlreadyClaimed();

        // casting to 'uint64' is safe because inside the window block.timestamp is below EXPIRES_AT
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 claimedAt = uint64(block.timestamp);
        _claimedBitmap[wordIndex] = word | mask;
        _leafClaimed[leaf] = true;
        _records[index] = ClaimRecord({claimant: msg.sender, claimedAt: claimedAt, leaf: leaf});

        emit DropClaimed(DROP_HOUR, index, msg.sender, leaf, claimedAt);
    }

    /// @notice Sends the whole native ETH balance to `to`. Owner only, and only once the drop has expired.
    /// @param to Recipient of the balance; neither the zero address nor this contract.
    function sweepAfterExpiry(address payable to) external nonReentrant {
        if (msg.sender != OWNER) revert NotOwner();
        if (block.timestamp < EXPIRES_AT) revert NotExpired();
        if (to == address(0) || to == address(this)) revert InvalidRecipient();

        uint256 amount = address(this).balance;
        emit SweptAfterExpiry(to, amount);

        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SweepFailed();
    }

    /// @notice The only account that may call `sweepAfterExpiry`.
    function owner() external pure returns (address) {
        return OWNER;
    }

    /// @notice Label of this drop. It is not a token: there are no balances and no transfers.
    function symbol() external pure returns (string memory) {
        return "TLMD11";
    }

    /// @notice Always zero: this contract issues no token.
    function totalSupply() external pure returns (uint256) {
        return 0;
    }

    /// @notice Whether a claim would pass the time checks in the current block.
    function isWindowOpen() external view returns (bool) {
        return block.timestamp >= UNLOCK_AT && block.timestamp < EXPIRES_AT;
    }

    /// @notice Whether `index` has been claimed.
    function isClaimed(uint256 index) external view returns (bool) {
        return _claimedBitmap[index >> 8] & (1 << (index & 0xff)) != 0;
    }

    /// @notice Whether `leaf` has been recorded by a claim, under whichever index.
    function isLeafClaimed(bytes32 leaf) external view returns (bool) {
        return _leafClaimed[leaf];
    }

    /// @notice The 256 claim flags of indexes `wordIndex * 256` to `wordIndex * 256 + 255`, lowest bit first.
    function claimedBitmapWord(uint256 wordIndex) external view returns (uint256) {
        return _claimedBitmap[wordIndex];
    }

    /// @notice Who claimed `index`, with which leaf and when. All zero while `index` is unclaimed.
    function claimRecord(uint256 index) external view returns (address claimant, bytes32 leaf, uint64 claimedAt) {
        ClaimRecord storage record = _records[index];
        return (record.claimant, record.leaf, record.claimedAt);
    }

    /// @notice Whether `leaf` proves against `MERKLE_ROOT` with `proof`. Independent of time and of claims.
    /// @dev Plain `MerkleProof.verify`: unlike `claim`, it answers true for `MERKLE_ROOT` with an empty proof.
    function verifyLeaf(bytes32 leaf, bytes32[] calldata proof) external pure returns (bool) {
        return MerkleProof.verify(proof, MERKLE_ROOT, leaf);
    }
}
