pragma solidity ^0.8.0;

contract Hello {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function greet() public pure returns (string memory) {
        return "Hello, Ethereum!";
    }
}
