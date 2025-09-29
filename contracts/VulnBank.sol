pragma solidity ^0.8.0;

contract VulnBank {
    mapping(address => uint) public balances;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function kill(address target) public {
        // Dangerous: lets user choose selfdestruct target
        selfdestruct(payable(target));
    }
}
