### level0 – simple integer check

---

### 1. Binary analysis

To exploit the `level0` binary, you must provide the specific integer it is programmed to check for as a command-line argument.

- **Argument check**: The program takes your first command-line argument (`argv[1]`) and passes it to `atoi` to convert the string into an integer.
- **Comparison**: It compares this integer value to the hex value `0x1a7`.
- **Decimal conversion**: `0x1a7` is equal to **423** in decimal.
- **Reward**: If the input is exactly `423`, the program calls `setresgid` and `setresuid` to elevate privileges and then executes `/bin/sh` to give you a shell. If the input is incorrect, it simply prints `No !` and exits.

### 2. Exploit command

From the RainFall VM, logged in as the `level0` user and in the directory where the `level0` binary lives (usually your home directory), run:

```bash
./level0 423
```

### 3. Retrieving the flag

Once the command above grants you a shell, you will likely have the permissions of the `level1` user. You can then find the password for the next level by reading the `.pass` file in that user's home directory:

```bash
whoami        # Should return 'level1'
cat /home/user/level1/.pass
# Password:
# 1fe8a524fa4bec01ca4ea2a869af2a02260d4a7d5fe7e7c24d8617e6dca12d3a
```

