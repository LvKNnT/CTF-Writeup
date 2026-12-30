import ast
import re
from pathlib import Path

HERE = Path(__file__).parent

text = (HERE / "enc_flag").read_text()
a = int(re.search(r"a = (\d+)", text)[1])
b = int(re.search(r"b = (\d+)", text)[1])
cipher = ast.literal_eval(re.search(r"\[.*\]", text)[0])
p, g = 97, 31
key = pow(pow(g, b, p), a, p)
semi = [c // (key * 311) for c in cipher]
print("".join(chr(c ^ ord("trudeau"[i % 7])) for i, c in enumerate(semi))[::-1])
