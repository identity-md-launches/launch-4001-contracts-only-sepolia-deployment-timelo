# TimeLockMerkleDropH11 (TLMD11)

Hour 11 of 24 of the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
"Hour 11 — Odd-Tail Merkle Fold: No Trailing Leaf Ever Duplicated".

One standalone contract, `src/TimeLockMerkleDropH11.sol`, for Sepolia (chain id 11155111). It is a
non-token claim vault: during one 24-hour window an account can record, once per index and once per
leaf, that it presented a leaf that proves against a fixed Merkle root. A claim moves no value. There is no token, no
mint, no fee, no pause, no proxy and no upgrade path.

## Deployment parameters

The constructor takes no arguments and contains no check on `block.timestamp`, so it deploys the same
way before, during and after the window. Everything is a constant in the bytecode:

| Constant      | Value                                                                | Meaning                                         |
| ------------- | -------------------------------------------------------------------- | ----------------------------------------------- |
| `DROP_HOUR`   | `11`                                                                 | hour of the series                              |
| `UNLOCK_AT`   | `1798689600`                                                         | 2026-12-31T04:00:00Z, first second claims pass  |
| `EXPIRES_AT`  | `1798776000`                                                         | 2027-01-01T04:00:00Z, first second claims fail  |
| `MERKLE_ROOT` | `0xf75b3251e8ff9ec54892e1ad8b7e55ee0d4a084c62b66999cd003db3fac6101a` | root every leaf must prove against              |
| owner         | `0x293a101C65A367263141E0F354f1c6fCD190CEf3`                         | the launch's owner, read through `owner()`      |

`EXPIRES_AT - UNLOCK_AT` is exactly 86400 seconds. The window is `[UNLOCK_AT, EXPIRES_AT)`.

The owner is a constant rather than a constructor argument because the brief asks for zero constructor
arguments and the contract is deployed by a factory, which must not become the owner. Ownership cannot
be transferred or renounced. Launch manifest: one contract, `TimeLockMerkleDropH11`, with an empty
`constructorArgs` list.

## Interface

| Function                                                     | Behaviour                                                                 |
| ------------------------------------------------------------ | ------------------------------------------------------------------------- |
| `claim(uint256 index, bytes32 leaf, bytes32[] proof)`        | records a claim, see below                                                |
| `sweepAfterExpiry(address payable to)`                       | owner only, from `EXPIRES_AT` on: sends the whole ETH balance to `to`     |
| `symbol()`                                                   | `"TLMD11"`                                                                |
| `totalSupply()`                                              | `0`, always                                                               |
| `isWindowOpen()`                                             | `block.timestamp >= UNLOCK_AT && block.timestamp < EXPIRES_AT`            |
| `isClaimed(uint256 index)`                                   | whether the index has been claimed                                        |
| `claimRecord(uint256 index)`                                 | `(claimant, leaf, claimedAt)`, all zero while unclaimed                   |
| `isLeafClaimed(bytes32 leaf)`                                | whether the leaf has been recorded by a claim, under whichever index      |
| `verifyLeaf(bytes32 leaf, bytes32[] proof)`                  | `MerkleProof.verify(proof, MERKLE_ROOT, leaf)`; ignores time and claims   |
| `claimedBitmapWord(uint256 wordIndex)`                       | the 256 claim flags of indexes `wordIndex*256 … wordIndex*256+255`        |
| `owner()`                                                    | the fixed owner                                                           |
| `receive()`                                                  | accepts ETH, emits `Funded(from, amount)`                                 |

`claim` checks, in this order, and reverts with the first that applies:

1. `NotYetUnlocked()` if `block.timestamp < UNLOCK_AT`
2. `DropExpired()` if `block.timestamp >= EXPIRES_AT`
3. `AlreadyClaimed()` if the index is already claimed
4. `InvalidProof()` if `proof` is empty, or if `MerkleProof.verify(proof, MERKLE_ROOT, leaf)` is false
5. `LeafAlreadyClaimed()` if this leaf has already been recorded under another index

It then sets the index's bit in a packed bitmap (256 indexes per storage word), marks the leaf as
used, stores the caller, the leaf and `uint64(block.timestamp)`, and emits
`DropClaimed(uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt)`.
`claim` is not payable and makes no external call.

`sweepAfterExpiry` reverts with `NotOwner()`, `NotExpired()` (before `EXPIRES_AT`), `InvalidRecipient()`
(zero address or the contract itself) or `SweepFailed()` (the recipient refused the ETH; the balance
stays and the owner can sweep to another address). It is guarded by OpenZeppelin's `ReentrancyGuard` and
emits `SweptAfterExpiry(to, amount)`. It can be called again for ETH that arrives later.

## What a claim does and does not prove

The contract verifies what the brief specifies: that the `leaf` the caller passes proves against
`MERKLE_ROOT` through OpenZeppelin's sorted-pair `MerkleProof.verify`. On top of that, `claim` (not
`verifyLeaf`) applies two rules that need no knowledge of how the leaves were built:

- The proof must not be empty. With no sibling, the only "leaf" that verifies is `MERKLE_ROOT` itself,
  a public constant, so without this rule anyone could occupy every index without holding a leaf.
  `verifyLeaf` stays the plain verifier and still answers `true` for the root with an empty proof.
- A leaf is accepted once. A `(leaf, proof)` pair that became public with a claim cannot be replayed
  under other indexes, so a tree of n leaves gives at most n records from its leaves.

Assumptions these two rules make about the tree behind `MERKLE_ROOT`:

- It has at least two leaves. A one-leaf tree (leaf equal to the root) would be unclaimable; it would
  also authenticate nobody, since its leaf is the public root.
- No two indexes share the same leaf value. If two did, only the first to claim would be recorded.

What is still open. The brief gives the root but not how its leaves are encoded, so the contract cannot
compute a leaf from `index` and `msg.sender` and therefore cannot tie a leaf to an index or to the
caller. Each consequence is pinned by a test named `test_property_*`:

- A leaf that has not been claimed yet is accepted under any free index and from any caller. Whoever
  submits a valid pair first is recorded, and the leaf is then spent. Someone who learns an unclaimed
  pair (from a published tree, from a pending transaction, or by rebuilding a neighbour's proof from the
  siblings in their own) can record it before the account it was meant for, or occupy another account's
  index with it. The affected account can still record its own leaf under a free index as long as the
  leaf itself was not taken.
- An inner node of the tree verifies with the rest of its path, so someone who knows one can record it
  once, under any free index.
- The contract is a record, not an authenticator. Nothing of value is released by a claim, so the effect
  is limited to the records: an index can be occupied by the wrong account or with the wrong leaf.

Whoever consumes the records must therefore check them off chain: for each `DropClaimed` event (or
`claimRecord`), accept it only if `leaf` equals the leaf the tree holds at `index` and `claimant` is
the account that leaf was issued to. A record that fails that check is noise, and there is no on-chain
way to replace it.

### Open decision for the requester

Closing the above on chain needs the exact leaf encoding of the tree behind `MERKLE_ROOT`. If it is
OpenZeppelin's standard leaf over the index and the claimant,
`keccak256(bytes.concat(keccak256(abi.encode(index, account))))`, one line in `claim` before the proof
check does it, with the same ABI and errors:

```solidity
if (leaf != keccak256(bytes.concat(keccak256(abi.encode(index, msg.sender))))) revert InvalidProof();
```

That line was not added on a guess: if the real leaves are encoded any other way (packed, with extra
fields, without the claimant's address), every claim would revert and the drop could not be claimed at
all, with no way to correct it after deployment. Until the encoding is confirmed, keep the tree and the
proofs private (hand each claimant only their own leaf and proof), and treat the on-chain records as
described above. If the leaves do not commit to the claimant's address, no contract change can bind a
claim to its caller.

"Odd-tail fold" is a property of how the tree is built off chain: a level with an odd number of nodes
carries its last node up unchanged instead of pairing it with a copy of itself. The contract's verifier
works with such trees as it is (the tail's proof is simply shorter); `test/utils/OddTailMerkle.sol`
builds them for the tests and shows that the duplicated-tail convention gives a different root whose
proofs are rejected.

## Trust assumptions and powers

- Owner (`0x293a…CEf3`): one power, `sweepAfterExpiry`, usable only from `EXPIRES_AT`. The owner cannot
  pause, change the root or the times, alter or delete records, or take ETH during or before the window.
- ETH: the contract accepts plain ETH transfers. Sending ETH is never needed to claim and a claim never
  pays any out. ETH sent to the contract belongs to the owner's sweep after expiry and cannot be
  recovered by the sender or anyone else before that.
- Time: the window is read from `block.timestamp`, which a block proposer can shift by a few seconds.
  Claims aimed at the first or last seconds of the window can land on the wrong side of a boundary.
- First come, first served per index and per leaf: a pending claim is visible in the mempool, and the
  leaf is not bound to its caller (see the section above).
- The root, the times and the owner are fixed in the bytecode. A mistake in any of them is corrected
  only by deploying another contract.

## Operational responsibilities

- Requester: give each claimant their index, leaf and proof so they can build their call, confirm the
  tree has at least two leaves and no repeated leaf, and validate records off chain as described above.
  Publishing the whole tree before the window closes lets anyone record its leaves first; see "Open
  decision for the requester".
- Owner: after `EXPIRES_AT`, call `sweepAfterExpiry(to)` if the contract holds ETH. The call needs a
  wallet that can send a transaction from `0x293a…CEf3`; there is no deadline.
- Deployer (IMD's launch): deploys the bytecode as built and verifies the source on the explorer. This
  repository deploys nothing and holds no keys; there is no deploy script because the launch deploys
  from the build output and the constructor has no arguments.

## After launch

Nothing to configure. There is no setter in the contract.

## Build and test

```sh
forge build
forge test
forge fmt --check
```

`foundry.toml` pins `solc = "0.8.26"`, `evm_version = "cancun"`, optimizer on (200 runs) and
`bytecode_hash = "none"`. The source is written for Solidity 0.8.24 (`pragma solidity ^0.8.24`) and
also compiles unchanged with 0.8.24 (`forge build --use 0.8.24`); the pin is 0.8.26 because the launch's
protected deployment tests are fixed to `pragma solidity 0.8.26` and are compiled with this
configuration. Runtime size is about 2.7 kB.

Dependencies are vendored as ordinary files under `lib/` (no submodules):

- OpenZeppelin Contracts 5.4.0: only `utils/ReentrancyGuard.sol`, `utils/cryptography/MerkleProof.sol`
  and `utils/cryptography/Hashes.sol`, unmodified, with their licence.
- forge-std 1.11.0 (`src/` and licences), used by the tests only.

### What the tests cover

`test/TimeLockMerkleDropH11.t.sol` (unit, `vm.warp` and fuzz) and
`test/TimeLockMerkleDropH11.invariant.t.sol` (handler-driven invariants):

- constants, `symbol`, `totalSupply`, owner is the launch owner and not the deployer, deployment from
  the bare creation code, constructor never reverts at any timestamp (fuzzed over all of `uint256`);
- claim reverts at `UNLOCK_AT - 1`, succeeds at `UNLOCK_AT` and at `EXPIRES_AT - 1`, reverts at
  `EXPIRES_AT`, duplicate claim reverts, order of the checks, event contents, stored record;
- an empty proof is refused for the root and for any other value, at any index, from any caller, on
  the unmodified production contract; a one-leaf tree is not claimable and a two-leaf tree is;
- a leaf that was claimed is refused under every other index and from every caller, the rightful
  account of that other index can still claim, and n leaves never give more than n records;
- invalid proofs (wrong leaf, another leaf's proof, empty, truncated, extended, bit-flipped, random)
  revert and change nothing;
- trees of 2 to 40 leaves with odd tails, every leaf claimable; duplicated-tail proofs rejected;
- bitmap packing across words, the largest index, exactly one bit set per claim;
- sweep: `NotOwner` for everyone else at any time, `NotExpired` at `EXPIRES_AT - 1`, success at
  `EXPIRES_AT`, bad recipients, refusing recipient, repeated sweeps, records untouched, and a
  re-entering owner stopped by `ReentrancyGuardReentrantCall`;
- invariants over random sequences of claims, funding, sweeps and time steps: ETH is conserved and
  leaves only through the owner's sweep after expiry; claims happen only inside the window, once per
  index, once per leaf, never with an invalid or empty proof; records and bitmap match the handler's
  books.

The leaves behind the production root are not in this repository, so no test can build a real proof
against it. Tests that need proofs deploy the production creation bytecode with one change: each
occurrence of the 32-byte production root is replaced by a root the test built
(`test/utils/DropFixture.sol`). All other bytes are the ones the launch deploys. Tests that need no
proof run against the unmodified contract.

### Not covered

- No proof from the real tree was checked against `MERKLE_ROOT`; the root is taken from the brief as
  given. Check one real proof with `verifyLeaf` on the deployed contract before the window opens.
- Binding a leaf to its index and caller is not implemented and so not tested; the tests named
  `test_property_*` show what remains possible without it.
- Slither and other static analysers were not run here. `forge build` prints lint notes about
  `block.timestamp` comparisons (the purpose of the contract), an event after the internal
  `MerkleProof.verify` call (not an external call) and the ETH transfer in the sweep (guarded, and the
  last statement of the function).
- Passing tests are not a security audit.
