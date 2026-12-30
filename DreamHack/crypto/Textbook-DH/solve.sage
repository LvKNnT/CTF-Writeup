# ==================== LIBRARIES ====================

import argparse
import hashlib
import re
import socket

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


# ==================== CHALLENGE MODULES ====================

# No challenge-specific helper modules are required.


# ==================== HOST / PORT ====================

HOST = None
PORT = None


# ==================== SUB ====================

PROMPT = b">> "


def derive_aes_key(shared_secret):
    return hashlib.md5(str(shared_secret).encode()).digest()


def decrypt_half(ciphertext_hex, shared_secret=1):
    cipher = AES.new(derive_aes_key(shared_secret), AES.MODE_ECB)
    return unpad(cipher.decrypt(bytes.fromhex(ciphertext_hex)), 16)


def recv_until(sock, marker):
    data = bytearray()
    while marker not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError(f"connection closed before marker {marker!r}")
        data.extend(chunk)
    return bytes(data)


def recv_all(sock):
    data = bytearray()
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            return bytes(data)
        data.extend(chunk)


def parse_ciphertexts(transcript):
    alice_match = re.search(rb"Alice:\s*([0-9a-fA-F]+)", transcript)
    bob_match = re.search(rb"Bob:\s*([0-9a-fA-F]+)", transcript)
    if alice_match is None or bob_match is None:
        raise ValueError(f"could not parse ciphertexts from transcript: {transcript!r}")
    return alice_match.group(1).decode(), bob_match.group(1).decode()


# ==================== ATTACK ====================

def attack(host, port):
    with socket.create_connection((host, port), timeout=10) as sock:
        # Force Bob's shared secret: 1^bob.x mod p = 1.
        recv_until(sock, PROMPT)
        sock.sendall(b"1\n")

        # Force Alice's shared secret: 1^alice.x mod p = 1.
        recv_until(sock, PROMPT)
        sock.sendall(b"1\n")

        transcript = recv_all(sock)

    alice_ct, bob_ct = parse_ciphertexts(transcript)
    return decrypt_half(alice_ct) + decrypt_half(bob_ct)


def self_test():
    expected = b"DH{synthetic_textbook_dh_test}"
    split = len(expected) // 2
    cipher = AES.new(derive_aes_key(1), AES.MODE_ECB)
    alice_ct = cipher.encrypt(pad(expected[:split], 16)).hex()
    bob_ct = cipher.encrypt(pad(expected[split:], 16)).hex()
    transcript = f"Alice: {alice_ct}\nBob: {bob_ct}\n".encode()

    parsed_alice, parsed_bob = parse_ciphertexts(transcript)
    recovered = decrypt_half(parsed_alice) + decrypt_half(parsed_bob)
    assert recovered == expected
    print("self-test passed: forcing shared secret 1 recovers both halves")


# ==================== CORE ====================

def main():
    parser = argparse.ArgumentParser(description="Solve Dreamhack Textbook-DH")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    if args.host is None or args.port is None:
        parser.error("provide the scoped challenge endpoint with --host and --port")

    flag = attack(args.host, args.port)
    print(f"flag: {flag.decode('ascii')}")


if __name__ == "__main__":
    main()
