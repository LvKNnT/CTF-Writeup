from pathlib import Path

HERE = Path(__file__).parent

body = (HERE / "data.enc").read_text().strip()[8:-1]
for k in range(26):
    print(k, "academy{" + "".join(chr((ord(c) - 97 + k) % 26 + 97) for c in body) + "}")
