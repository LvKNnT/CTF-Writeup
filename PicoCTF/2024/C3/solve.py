from pathlib import Path

HERE = Path(__file__).parent

lookup1 = "\n \"#()*+/1:=[]abcdefghijklmnopqrstuvwxyz"
lookup2 = "ABCDEFGHIJKLMNOPQRSTabcdefghijklmnopqrst"

out, prev = "", 0
for ch in (HERE / "ciphertext").read_text().strip():
    prev = (lookup2.index(ch) + prev) % 40
    out += lookup1[prev]
print(out)

# The decoded program prints its own characters at cube indices
print("academy{" + "".join(out[i ** 3] for i in range(1, 100) if i ** 3 < len(out)) + "}")
