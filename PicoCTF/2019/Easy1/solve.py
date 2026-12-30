cipher, key = "UFJKXQZQUNB", "SOLVECRYPTO"
print("academy{" + "".join(chr((ord(c) - ord(k)) % 26 + 65) for c, k in zip(cipher, key)) + "}")
