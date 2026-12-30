from itertools import permutations
from pathlib import Path

HERE = Path(__file__).parent

text = (HERE / "message.txt").read_text().strip("\n")
blocks = [text[i:i + 3] for i in range(0, len(text), 3)]
for perm in permutations(range(3)):
    out = "".join(b[j] for b in blocks for j in perm if j < len(b))
    if "academy{" in out:
        print(perm, out)
