import re

from Crypto.Util.number import long_to_bytes
from gmpy2 import iroot
from pathlib import Path

HERE = Path(__file__).parent

text = (HERE / "encrypted-messages.txt").read_text()
found = set()
for c in re.findall(r"^c: (\d+)", text, re.M):
    root, exact = iroot(int(c), 3)
    if exact:
        found.add(long_to_bytes(int(root)).decode())
print("\n".join(sorted(found)))
