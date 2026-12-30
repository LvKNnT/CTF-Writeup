import binascii
import re
import socket
import sys

from Crypto.Cipher import DES

# Double DES: C = E_k2(E_k1(m)) in ECB, but each key is 6 digits padded with two
# spaces -> only 10^6 possibilities per key. Meet-in-the-middle: encrypt a known
# plaintext block under every k1 (store middle -> k1), then decrypt the matching
# ciphertext under every k2 and look for a stored middle value. Recovers (k1, k2)
# in ~2*10^6 DES ops, then decrypts the flag ciphertext. Flag is non-standard.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 17436)
N = 10 ** 6


def keys():
    for i in range(N):
        yield f"{i:06d}  ".encode()


def recv_until(s, marker):
    buf = b""
    while marker not in buf:
        x = s.recv(4096)
        if not x:
            break
        buf += x
    return buf


def main():
    s = socket.create_connection((HOST, PORT), timeout=30)
    s.settimeout(30)
    head = recv_until(s, b"encrypt? ")
    flag_ct = binascii.unhexlify(re.search(rb"Here is the flag:\s*([0-9a-f]+)", head).group(1))

    # Chosen known plaintext: send 8 bytes; server pads with a full space block,
    # so the FIRST ciphertext block corresponds to our known 8-byte block.
    known = b"01234567"
    s.sendall(binascii.hexlify(known) + b"\n")
    resp = recv_until(s, b"encrypt? ")
    ct_hex = re.search(rb"([0-9a-f]+)", resp).group(1)
    C = binascii.unhexlify(ct_hex)[:8]
    s.close()

    # MITM
    table = {}
    for k in keys():
        table[DES.new(k, DES.MODE_ECB).encrypt(known)] = k
    k1 = k2 = None
    for k in keys():
        mid = DES.new(k, DES.MODE_ECB).decrypt(C)
        if mid in table:
            k1, k2 = table[mid], k
            break
    assert k1 and k2, "keys not found"
    print("KEY1", k1, "KEY2", k2)

    inner = DES.new(k2, DES.MODE_ECB).decrypt(flag_ct)
    flag = DES.new(k1, DES.MODE_ECB).decrypt(inner)
    print("FLAG:", flag.decode(errors="replace").rstrip())


if __name__ == "__main__":
    main()
