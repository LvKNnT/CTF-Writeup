from itertools import product

A = "abcdefghijklmnop"
enc = [A.index(c) for c in "lffjmglobnhiimagaciiihpaiceiegfodinoieffpaineiedfjaladiffipbidek"]
HEX = b"abcdef0123456789"

for size in range(1, 15):
    # Every key nibble must keep every byte it touches inside the hex alphabet.
    # Propagate constraints as sets of (high, low) nibble pairs over the key.
    pairs = {}
    for i in range(0, len(enc), 2):
        slot = (i % size, (i + 1) % size)
        ok = {((enc[i] - (h >> 4)) % 16, (enc[i + 1] - (h & 15)) % 16) for h in HEX}
        pairs[slot] = pairs.get(slot, ok) & ok
    keys = [{}]
    for (x, y), ok in pairs.items():
        keys = [
            {**k, x: a, y: b}
            for k, (a, b) in product(keys, ok)
            if k.get(x, a) == a and k.get(y, b) == b and (x != y or a == b)
        ]
    for k in keys:
        nib = [(c - k[i % size]) % 16 for i, c in enumerate(enc)]
        flag = bytes(16 * a + b for a, b in zip(nib[::2], nib[1::2])).decode()
        print(size, "".join(A[k[i]] for i in range(size)), "academy{" + flag + "}")
