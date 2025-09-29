// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract FlowVuln {
    mapping(address => bool) public admins;
    mapping(address => bool) public users;
    address public owner;

    modifier onlyAdmins() {
        require(admins[msg.sender], "Not admin");
        _;
    }

    modifier onlyUsers() {
        require(users[msg.sender], "Not user");
        _;
    }

    function registerSelf() public {
        users[msg.sender] = true;
    }

    function referUser(address user) public onlyUsers {
        users[user] = true;
    }

    function referAdmin(address adm) public onlyUsers {
        admins[adm] = true;
    }

    function changeOwner(address o) public onlyAdmins {
        owner = o;
    }

    function kill() public onlyAdmins {
        selfdestruct(payable(owner));
    }
}
