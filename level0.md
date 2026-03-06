# level0

---

```text
To exploit the level0 binary, you must provide the specific integer it is programmed to check for as a command-line argument.

1. Binary Analysis
The disassembly of the main function reveals the following logic:


Argument Check: The program takes your first command-line argument (argv[1]) and passes it to atoi to convert the string into an integer.


The Comparison: It compares this integer value to the hex value 0x1a7.

Decimal Conversion: Hex 0x1a7 is equal to 423 in decimal.


The Reward: If the input is exactly 423, the program calls setresgid and setresuid to elevate privileges and then executes /bin/sh to give you a shell. If the input is incorrect, it simply prints "No !" and exits.

2. The Exploit Command
To get the shell and access the next level's code or password, run the binary with the argument 423:

Bash
./level0 423

3. Retrieving the Flag
Once the command above grants you a shell, you will likely have the permissions of the level1 user. You can then find the password for the next level by reading the .pass file in that user's home directory:

Bash
whoami # Should return 'level1'
cat /home/user/level1/.pass
Password: 1fe8a524fa4bec01ca4ea2a869af2a02260d4a7d5fe7e7c24d8617e6dca12d3a
```
