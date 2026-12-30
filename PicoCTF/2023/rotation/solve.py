from pathlib import Path

HERE = Path(__file__).parent

text = (HERE / "encrypted.txt").read_text().strip()
for k in range(26):
    out = "".join(chr((ord(c) - 97 + k) % 26 + 97) if c.isalpha() else c for c in text)
    if out.startswith("academy{"):
        print(k, out)
