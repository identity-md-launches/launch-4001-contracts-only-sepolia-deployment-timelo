// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimeLockMerkleDropH11} from "../src/TimeLockMerkleDropH11.sol";
import {DropFixture} from "./utils/DropFixture.sol";
import {OddTailMerkle} from "./utils/OddTailMerkle.sol";
import {WalletGas} from "./utils/WalletGas.sol";

/// @dev A recipient that does real work when it is paid (cold storage writes and an event), so a transfer
/// starved of gas fails inside the recipient and not in the drop.
contract BookkeepingRecipient {
    event Booked(uint256 indexed entry, uint256 amount);

    uint256[] public entries;
    uint256 public total;

    receive() external payable {
        entries.push(msg.value);
        total += msg.value;
        emit Booked(entries.length, msg.value);
    }
}

/// @notice `sweepAfterExpiry` catches a failed call, so it must not be able to succeed at the gas a wallet
/// sends (the lowest limit that does not revert) with the ETH left behind. `claim` and plain funding are
/// what other people send, so they are held to the same.
contract TimeLockMerkleDropH11WalletGasTest is DropFixture, WalletGas {
    TimeLockMerkleDropH11 internal drop;
    bytes32[] internal leaves;
    address[] internal accounts;
    address payable internal treasury = payable(makeAddr("gas treasury"));

    function setUp() public {
        (bytes32[] memory l, address[] memory a) = _makeLeaves(11, 0x6a5);
        leaves = l;
        accounts = a;
        drop = _deployWithRoot(OddTailMerkle.root(l));
    }

    function test_walletGas_sweepToAFreshAccount() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        assertSameAtWalletGas(OWNER, address(drop), abi.encodeCall(drop.sweepAfterExpiry, (treasury)));
    }

    function test_walletGas_sweepOfAnEmptyBalance() public {
        vm.warp(EXPIRES_AT);
        assertSameAtWalletGas(OWNER, address(drop), abi.encodeCall(drop.sweepAfterExpiry, (treasury)));
    }

    function test_walletGas_sweepToAContractThatWorksOnReceipt() public {
        BookkeepingRecipient recipient = new BookkeepingRecipient();
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        assertSameAtWalletGas(
            OWNER, address(drop), abi.encodeCall(drop.sweepAfterExpiry, (payable(address(recipient))))
        );
    }

    /// @dev Whatever the gas limit, a sweep is all or nothing: it succeeds with every wei delivered and
    /// booked by the recipient, or it reverts with every wei still in the drop.
    /// forge-config: default.fuzz.runs = 1000
    function testFuzz_walletGas_sweepIsAllOrNothingAtAnyGas(uint256 gasLimit) public {
        gasLimit = bound(gasLimit, 1_000, 250_000);
        BookkeepingRecipient recipient = new BookkeepingRecipient();
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);

        vm.prank(OWNER);
        (bool ok,) =
            address(drop).call{gas: gasLimit}(abi.encodeCall(drop.sweepAfterExpiry, (payable(address(recipient)))));

        assertEq(address(recipient).balance, ok ? 1 ether : 0, "delivered");
        assertEq(recipient.total(), ok ? 1 ether : 0, "booked by the recipient");
        assertEq(address(drop).balance, ok ? 0 : 1 ether, "left in the drop");
    }

    function test_walletGas_claim() public {
        vm.warp(UNLOCK_AT);
        for (uint256 i; i < 11; i += 5) {
            bytes memory data = abi.encodeCall(drop.claim, (i, leaves[i], OddTailMerkle.proof(leaves, i)));
            assertSameAtWalletGas(accounts[i], address(drop), data);
        }
    }

    function test_walletGas_funding() public {
        vm.deal(accounts[0], 1 ether);
        assertSameAtWalletGas(accounts[0], address(drop), 1 ether, "");
    }
}
