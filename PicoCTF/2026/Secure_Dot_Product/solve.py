import ast
import re
import socket
import sys

import sha512ext
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# Secure Dot Product: the 32-byte AES key that encrypts the flag is ALSO the
# server's "key vector". The service computes dot(my_vector, key) but only for
# vectors whose sha512(salt + vector) hash I provide. The salt is a secret PREFIX,
# and 5 (vector, hash) pairs are given -> SHA-512 length extension forges hashes
# for crafted vectors. parse_vector keeps only [0-9,[]] (strips signs/spaces), so
# coefficients are the ABS values. A crafted vector with base-256 "slots" reads
# key bytes above the extended vector's length in one query; the 5 trusted-vector
# equations recover the low bytes. Needs the shortest trusted vector <= 5 long, so
# we reconnect until the set is favorable.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 26898)
SALT = 256
ALLOWED = set("0123456789,[]")


def recv_until(s, marker):
    s.settimeout(30)
    buf = b""
    while marker not in buf.decode(errors="replace"):
        x = s.recv(65536)
        if not x:
            raise EOFError(buf.decode(errors="replace"))
        buf += x
    return buf.decode(errors="replace")


def encode_line(decoded):
    out = []
    for ch in decoded:
        cp = ord(ch)
        out.append(ch if 0x20 <= cp < 0x7f and ch != "\\" else "\\x%02x" % cp)
    return "".join(out)


def query(s, vector_str, hash_str):
    s.sendall(encode_line(vector_str).encode() + b"\n")
    recv_until(s, "salted hash:")
    s.sendall(hash_str.encode() + b"\n")
    resp = recv_until(s, "\n")
    for _ in range(3):
        if "dot product is:" in resp or "Untrusted" in resp or "Invalid" in resp:
            break
        resp += recv_until(s, "\n")
    m = re.search(r"dot product is:\s*(-?\d+)", resp)
    if not m:
        raise RuntimeError("rejected: " + resp.strip())
    return int(m.group(1))


def attempt():
    s = socket.create_connection((HOST, PORT), timeout=30)
    banner = recv_until(s, "Enter your vector:")
    iv = bytes.fromhex(re.search(r"IV:\s*([0-9a-f]+)", banner).group(1))
    ct = bytes.fromhex(re.search(r"Ciphertext:\s*([0-9a-f]+)", banner).group(1))
    trusted = []
    for vs, hs in re.findall(r"\((\[[^\]]*\]),\s*'([0-9a-f]+)'\)", banner):
        trusted.append((ast.literal_eval(vs), hs))
    lengths = [len(v) for v, _ in trusted]
    kmin = min(lengths)
    if kmin > 5:
        s.close()
        return None, "kmin=%d" % kmin

    vmin, hmin = min(trusted, key=lambda t: len(t[0]))
    k = len(vmin)
    original = str(vmin)[1:-1]          # exactly what the server hashed (inner)

    # base-256 slot vector for positions k..31 (low 4 bytes reserved for the combo)
    coeffs = [256 ** (4 + (p - k)) for p in range(k, 32)]
    append = "," + ",".join(str(c) for c in coeffs) + "]"
    prefix_len = SALT + len(original.encode("latin-1"))
    new_hash, glue = sha512ext.hashpump(hmin, prefix_len, append.encode("latin-1"))
    new_msg = original.encode("latin-1") + glue + append.encode("latin-1")
    if any(chr(b) in ALLOWED for b in glue):
        s.close()
        return None, "glue dirty"

    decoded = "[" + new_msg.decode("latin-1") + "Z"   # [1:-1] == new_msg
    dot = query(s, decoded, new_hash)
    combo_bits = 32
    key = [0] * 32
    for j in range(32 - k):
        key[k + j] = (dot >> (combo_bits + 8 * j)) & 0xFF

    # 5 trusted-vector equations -> recover low bytes (positions 0..k-1)
    import sympy
    syms = sympy.symbols("x0:%d" % k, integer=True)
    eqs = []
    for v, h in trusted:
        d = query(s, str(v), h)
        lhs = sum(abs(v[i]) * (syms[i] if i < k else key[i]) for i in range(len(v)))
        eqs.append(sympy.Eq(lhs, d))
    sol = sympy.solve(eqs, syms, dict=True)
    s.close()
    if not sol:
        return None, "no solution"
    sol = sol[0]
    for i in range(k):
        key[i] = int(sol[syms[i]])
    key_bytes = bytes(key)
    flag = unpad(AES.new(key_bytes, AES.MODE_CBC, iv).decrypt(ct), 16)
    return flag.decode(errors="replace"), "ok"


def main():
    for tries in range(40):
        try:
            flag, why = attempt()
        except (EOFError, RuntimeError, OSError) as e:
            print("retry:", e)
            continue
        if flag:
            print("FLAG:", flag)
            return
        print("reconnect:", why)
    print("gave up")


if __name__ == "__main__":
    main()
