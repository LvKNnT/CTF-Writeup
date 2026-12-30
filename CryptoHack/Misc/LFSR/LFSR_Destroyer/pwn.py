"""
End-to-end exploit against the live LFSR_Destroyer server.

Same connection is used for both keystream collection and flag retrieval,
because the server re-randomises self.key per connection.

Usage:
    python pwn.py HOST PORT
"""
import sys
import json
import socket
import time

from cipher import StreamCipher, key_int_to_bits
from solver_fast import solve_fast

LIMIT = 2500   # max bytes we may encrypt


def recv_line(sock):
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 13404

    print(f"[*] connecting to {host}:{port}")
    sock = socket.create_connection((host, port))
    sock.settimeout(60)

    banner = recv_line(sock)
    print("[*] banner:", banner.decode(errors="replace").strip())

    # 1) request keystream: encrypt LIMIT zero bytes -> ciphertext == keystream
    payload = {"option": "encrypt", "plaintext": "00" * LIMIT}
    sock.sendall((json.dumps(payload) + "\n").encode())
    resp = json.loads(recv_line(sock).decode())
    if "ciphertext" not in resp:
        print("[-] unexpected response:", resp)
        return
    ks_bytes = bytes.fromhex(resp["ciphertext"])
    print(f"[*] received {len(ks_bytes)} keystream bytes")

    # bits, MSB-first per byte (matches the cipher's clock order)
    ks_bits = []
    for byte in ks_bytes:
        for i in range(7, -1, -1):
            ks_bits.append((byte >> i) & 1)

    # 2) solve for the key
    t0 = time.time()
    cands, rank, kd = solve_fast(ks_bits)
    print(f"[*] solve took {time.time()-t0:.1f}s  (rank={rank}, kernel_dim={kd})")

    recovered = None
    for cand in cands:
        sc = StreamCipher(key_int_to_bits(cand))
        if sc.keystream_bits(len(ks_bits)) == ks_bits:
            recovered = cand
            break
    if recovered is None:
        print("[-] failed to recover a verified key")
        return
    print(f"[+] recovered key = {recovered}")

    # 3) submit the key on the SAME connection
    sock.settimeout(120)
    sock.sendall((json.dumps({"option": "get_flag", "key": str(recovered)}) + "\n").encode())
    final = recv_line(sock).decode().strip()
    print("[+] server:", final)


if __name__ == "__main__":
    main()
