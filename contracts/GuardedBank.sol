pragma solidity ^0.8.0;

contract GuardedBank {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function kill(address target) public {
        require(msg.sender == owner, "Only owner can selfdestruct");
        selfdestruct(payable(target));
    }
}
