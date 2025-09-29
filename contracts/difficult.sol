// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Difficult {
    // State variables
    address public owner;
    uint256 public bal;
    uint256 public counter;
    bool public initialized;
    address public prev;
    address public target;
    uint256 public priceToBecomeOwner;

    constructor() {
        owner = msg.sender; // guarded in constructor
        initialized = true;
    }

    // ACL-guarded function
    function withdraw() public {
        require(msg.sender == owner, "Not owner"); // ACL check
        payable(msg.sender).transfer(bal);
        bal = 0;
    }

    // ACL-guarded increment
    function addToCounter() public {
        if (msg.sender == owner) { // ACL check
            counter += 1;
        }
    }

    // Delegation with ACL
    function doDelegateCallWithMsgSender(address _target) public {
        require(msg.sender == owner, "Not owner"); // ACL check
        target = _target;
        (bool success,) = target.delegatecall(abi.encodeWithSignature("doSomething()"));
        require(success, "delegatecall failed");
    }

    // Buy ownership: intentional behavior with payment
    function buyOwnership() public payable {
        require(msg.value >= priceToBecomeOwner, "Not enough ETH");
        prev = owner;
        owner = msg.sender; // guarded by payment
    }

    // Kill contract: intentionally unguarded for demonstration
    function kill() public {
        selfdestruct(payable(msg.sender));
    }

    // Function demonstrating tx.origin vulnerability
    function insecureAuth() public view returns(bool) {
        return tx.origin == owner;
    }
}
