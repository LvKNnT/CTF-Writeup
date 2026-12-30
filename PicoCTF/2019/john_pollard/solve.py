from Crypto.PublicKey import RSA
from sympy import factorint
from pathlib import Path

HERE = Path(__file__).parent

key = RSA.import_key((HERE / "cert").read_text())
p, q = sorted(factorint(key.n))
print(key.n, "=", p, "*", q)
print(f"academy{{{q},{p}}}")
