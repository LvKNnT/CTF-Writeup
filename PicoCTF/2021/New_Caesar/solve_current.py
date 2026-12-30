import string

ALPHABET = string.ascii_lowercase[:16]
enc = "mlnklfnknljflfmkmljijjmkjhjgml"

for k in range(16):
    nib = [(ALPHABET.index(c) - k) % 16 for c in enc]
    out = bytes(16 * a + b for a, b in zip(nib[::2], nib[1::2]))
    if all(32 < x < 127 for x in out):
        print(k, "academy{" + out.decode() + "}")
