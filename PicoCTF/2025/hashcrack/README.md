# hashcrack Writeup

## Summary

An interactive networking challenge reached with `nc chatelaine.cylabacademy.net <port>` (the host and port appear when the instance is launched). The server presents three password hashes in turn — MD5, SHA-1, then SHA-256 — each of a common password. Cracking all three reveals the flag.

Flag:

```text
academy{UseStr0nG_h@shEs_&PaSswDs!_0fef0e3f}
```

## Triage

The challenge is instance-based: launching it on the challenge page starts a server and prints a connection line. Connecting shows the first prompt:

```text
Welcome!! Looking For the Secret?

We have identified a hash: 482c811da5d5b4bc6d497ffa98491e38
Enter the password for identified hash:
```

The digest is 32 hex characters, so it is MD5. Each correct answer advances to a longer hash.

## Solve Path

The hashes are unsalted and belong to well-known weak passwords, so they are recognised rather than brute-forced.

### Stage 1: MD5

`482c811da5d5b4bc6d497ffa98491e38` is 32 hex chars (128 bits), the MD5 of `password123`:

```python
hashlib.md5(b"password123").hexdigest()  # 482c811da5d5b4bc6d497ffa98491e38
```

The server answers:

```text
Correct! You've cracked the MD5 hash with no secret found!
Flag is yet to be revealed!! Crack this hash: b7a875fc1ea228b9061041b7cec4bd3c52ab3ce3
```

### Stage 2: SHA-1

40 hex chars (160 bits) is SHA-1. The value is the SHA-1 of `letmein`:

```python
hashlib.sha1(b"letmein").hexdigest()  # b7a875fc1ea228b9061041b7cec4bd3c52ab3ce3
```

### Stage 3: SHA-256

64 hex chars (256 bits) is SHA-256: `916e8c4f79b25028c9e467f1eb8eee6d6bbdff965f9928310ad30a8d88697745`. This one was not in the smallest common-password list; it is the SHA-256 of `qwerty098`:

```python
hashlib.sha256(b"qwerty098").hexdigest()  # 916e8c4f...88697745
```

With all three answered in one session, the server prints the flag.

## Exploit

[`solve.py`](solve.py) connects to the instance, reads each hash, identifies it by digest length, replies with the matching password, and prints the flag. Pass the host and port from the launched instance:

```bash
python solve.py chatelaine.cylabacademy.net 37483
```

Key helpers:

- `identify`: picks the algorithm from the hash length (32/40/64 → md5/sha1/sha256) and returns the matching password, asserting the hash to be sure.

## Verification

Run against a live instance:

```text
$ python solve.py chatelaine.cylabacademy.net 37483
...
>> password123
Correct! You've cracked the MD5 hash with no secret found!
...
>> letmein
Correct! You've cracked the SHA-1 hash with no secret found!
...
>> qwerty098
Correct! You've cracked the SHA-256 hash with a secret found.
The flag is: academy{UseStr0nG_h@shEs_&PaSswDs!_0fef0e3f}
```

The flag was captured from the live instance during this session.

## Flag

```text
academy{UseStr0nG_h@shEs_&PaSswDs!_0fef0e3f}
```

## Lessons Learned

- Digest length identifies the hash family at a glance: 32 hex = MD5, 40 = SHA-1, 64 = SHA-256.
- Unsalted hashes of common passwords fall to a lookup; salting is what makes a stored password resist this.
- When a hash misses a short list, widen to a full wordlist (rockyou) rather than assuming it is uncrackable.
