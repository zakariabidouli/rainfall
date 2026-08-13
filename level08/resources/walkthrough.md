# level8

---

```text

README: Level 8 Exploit – Logical Heap Overlap
Vulnerability Analysis after decompilation

Target: ./level8

Vulnerability Type: Logical Heap Overlap / Improper Struct Size Allocation.

The Flaw: The program manages two global pointers, auth (ptr) and service. The login command checks a member at ptr + 32 (field_20) to determine if a shell should be granted. However, the auth command only allocates 4 bytes for ptr. This creates a discrepancy where the program reads memory 32 bytes ahead of a 4-byte allocation—memory that actually belongs to subsequent heap allocations (like those created by service).

Attack Steps

Initialize Auth: Provide the input `auth ` (the word `auth` followed by a **space**, then Enter). This triggers the `malloc(4)` call and assigns a heap address to `ptr`.


Note: If you just type `auth` without a space, the address remains `(nil)`, causing a Segmentation Fault during `login` because the program cannot read offset 32 from a null address.


Heap Spray (Service): Provide the input service. The service command uses strdup, which allocates new memory on the heap.


Verify Offset: Observe the addresses printed by the program. You need the address of service to be at least 32 bytes (0x20) greater than the address of auth.

Example: If auth is at 0x804a008, you need service to reach 0x804a028. You may need to call service multiple times to move the heap pointer forward.


Execution: Once the service allocation overlaps the memory location `ptr + 32` (that is, once the program prints addresses such that `service == auth + 0x20`, for example `auth = 0x804a008` and `service = 0x804a028`), provide the input `login`. The program reads the non-zero data in the `service` buffer, interprets it as a "True" authentication flag, and executes `system("/bin/sh")`.




level8@RainFall:~$ ./level8
(nil), (nil) 
auth                                           # add whitespace after "auth"
0x804a008, (nil) 
service
0x804a008, 0x804a018 
service
0x804a008, 0x804a028 
login
$ whoami
level9
$ cat /home/user/level8/.pass
cat: /home/user/level8/.pass: Permission denied
$ cat /home/user/level9/.pass
c542e581c5ba5162a85f767996e3247ed619ef6c6f7b76a59435545dc6259f8a
```
