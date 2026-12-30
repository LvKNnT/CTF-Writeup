import re
from hashlib import sha256

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from pathlib import Path

HERE = Path(__file__).parent

text = (HERE / "message.txt").read_text()
stamp = int(re.search(r"around (\d+)", text)[1])
ct = bytes.fromhex(re.search(r"\(hex\): ([0-9a-f]+)", text)[1])
for t in range(stamp - 3600, stamp + 3601):
    pt = AES.new(sha256(str(t).encode()).digest()[:16], AES.MODE_ECB).decrypt(ct)
    if pt.startswith(b"academy{"):
        print(t - stamp, unpad(pt, 16).decode())
