from Crypto.Util.number import long_to_bytes
from gmpy2 import iroot
from pathlib import Path

HERE = Path(__file__).parent

data = {k.strip(): v.strip() for k, v in (l.split(":", 1) for l in (HERE / "ciphertext").read_text().splitlines() if ":" in l)}
root, exact = iroot(int(data["ciphertext (c)"]), 3)
print(exact, long_to_bytes(int(root)).decode())
