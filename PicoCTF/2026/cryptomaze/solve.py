import ast
import re
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

text = (Path(__file__).parent / "output.txt").read_text()
state, taps = (ast.literal_eval(s) for s in re.findall(r"\[.*\]", text))
ct = bytes.fromhex(text.split()[-1])

bits = ""
for _ in range(128):
    bits += str(state[0])              # output the first bit
    fb = 0
    for t in taps:
        fb ^= state[t]
    state = state[1:] + [fb]           # shift left, feedback enters at the end
key = int(bits, 2).to_bytes(16, "big")
print(key.hex())
print(unpad(AES.new(key, AES.MODE_ECB).decrypt(ct), 16).decode())
