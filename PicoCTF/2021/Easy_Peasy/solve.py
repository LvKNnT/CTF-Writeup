import re
import socket
import sys

# Easy Peasy: a "one-time" pad that cycles a 50000-byte key. The flag is encrypted
# with key[0:L]. After the flag the key position is L; encrypting (KEY_LEN - L)
# bytes wraps the position back to 0, so encrypting L known bytes then reveals
# key[0:L]. XOR with the encrypted flag to recover it.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 48607)
KEY_LEN = 50000


def recv_until(s, marker):
    s.settimeout(8)
    buf = b""
    while marker not in buf:
        x = s.recv(65536)
        if not x:
            break
        buf += x
    return buf.decode(errors="replace")


def main():
    s = socket.create_connection((HOST, PORT), timeout=10)
    banner = recv_until(s, b"encrypt?")
    enc_flag = bytes.fromhex(re.search(r"encrypted flag!\s*\n([0-9a-f]+)", banner).group(1))
    L = len(enc_flag)

    # advance key position from L back to 0 (wrap)
    s.sendall(b"A" * (KEY_LEN - L) + b"\n")
    recv_until(s, b"encrypt?")

    # now position 0: encrypt L known bytes to recover key[0:L]
    s.sendall(b"A" * L + b"\n")
    resp = recv_until(s, b"encrypt?")
    ks_xor = bytes.fromhex(re.search(r"Here ya go!\s*\n([0-9a-f]+)", resp).group(1))
    key = bytes(k ^ ord("A") for k in ks_xor)        # key[0:L]
    flag = bytes(f ^ k for f, k in zip(enc_flag, key))
    s.close()
    print("academy{" + flag.decode(errors="replace") + "}")


if __name__ == "__main__":
    main()
