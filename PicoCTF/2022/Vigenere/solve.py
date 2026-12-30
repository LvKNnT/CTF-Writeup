from pathlib import Path

HERE = Path(__file__).parent

key, i, out = "CYLAB", 0, ""
for c in (HERE / "cipher.txt").read_text().strip():
    if c.isalpha():
        base = 65 if c.isupper() else 97
        c = chr((ord(c) - base - (ord(key[i % len(key)]) - 65)) % 26 + base)
        i += 1
    out += c
print(out)
