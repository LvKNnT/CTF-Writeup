import re
import socket
import subprocess
import sys

# RSA decryption oracle. The oracle decrypts anything except the password
# ciphertext itself, but RSA is multiplicative: decrypt c * 2^e to get 2*m mod n,
# then halve to recover the password m. Then the password decrypts secret.enc.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("chatelaine.cylabacademy.net", 32146)

C = int(open("password.enc").read().strip())  # RSA ciphertext of the password


def recv_all(s):
    s.settimeout(3)
    buf = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    except socket.timeout:
        pass
    return buf.decode(errors="replace")


def recover_password():
    s = socket.create_connection((HOST, PORT), timeout=10)
    recv_all(s)

    # Encrypt the raw byte 0x02 -> t = 2^e mod n. The oracle hex-encodes the input
    # bytes, so byte 0x02 becomes the integer 2.
    s.sendall(b"E\n")
    recv_all(s)
    s.sendall(b"\x02\n")
    enc = recv_all(s)
    t = int(re.search(r"mod n\)\s*([0-9]+)", enc).group(1))

    # Decrypt the blinded ciphertext c*t -> (c*t)^d = m * 2 (mod n).
    s.sendall(b"D\n")
    recv_all(s)
    s.sendall(str(C * t).encode() + b"\n")
    dec = recv_all(s)
    s.close()

    two_m = int(re.search(r"mod n\):\s*([0-9a-fA-F]+)", dec).group(1), 16)
    m = two_m // 2
    h = f"{m:x}"
    return bytes.fromhex(h if len(h) % 2 == 0 else "0" + h)


def main():
    pw = recover_password()
    print("password:", pw.decode())
    out = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-d", "-md", "sha256", "-in", "secret.enc", "-k", pw.decode()],
        capture_output=True,
    )
    print(out.stdout.decode(errors="replace").strip())


if __name__ == "__main__":
    main()
