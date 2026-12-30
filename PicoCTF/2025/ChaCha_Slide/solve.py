import re
import socket
import sys

from sage.all import GF, PolynomialRing

# ChaCha Slide: ChaCha20-Poly1305 reuses ONE nonce for both demo messages (and for
# our decrypt). Nonce reuse => the Poly1305 one-time key (r, s) repeats. Two known
# (ciphertext, tag) pairs give two tag equations; subtracting cancels s and yields
# a polynomial in r over GF(2^130-5) (the "forbidden attack"). Recover r (clamped),
# then s, then forge a tag for a ciphertext that decrypts to the goal string. The
# keystream is known (pt1 XOR ct1), so ct_goal = goal XOR keystream.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 31868)
GOAL = b"But it's only secure if used correctly!"
P = (1 << 130) - 5
CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffff


def recv_until(s, marker):
    s.settimeout(30)
    buf = b""
    while marker not in buf.decode(errors="replace"):
        x = s.recv(65536)
        if not x:
            break
        buf += x
    return buf.decode(errors="replace")


def blocks(ct):
    """Poly1305 AEAD message blocks (AAD empty): ct padded to 16, then lengths."""
    out = []
    for i in range(0, len(ct), 16):
        chunk = ct[i:i + 16].ljust(16, b"\x00")
        out.append(int.from_bytes(chunk, "little") + (1 << 128))
    lengths = (0).to_bytes(8, "little") + len(ct).to_bytes(8, "little")
    out.append(int.from_bytes(lengths, "little") + (1 << 128))
    return out


def poly(ct, R):
    r = R.gen()
    bl = blocks(ct)
    n = len(bl)
    return sum(b * r ** (n - j) for j, b in enumerate(bl))  # b1*r^n + ... + bn*r^1


def main():
    s = socket.create_connection((HOST, PORT), timeout=30)
    banner = recv_until(s, "What is your message?")
    pts = re.findall(r"Plaintext \(hex\): ([0-9a-f]+)", banner)
    cts = re.findall(r"Ciphertext \(hex\): ([0-9a-f]+)", banner)
    pt1 = bytes.fromhex(pts[0])
    full1 = bytes.fromhex(cts[0])
    full2 = bytes.fromhex(cts[1])
    ct1, tag1, nonce = full1[:-28], full1[-28:-12], full1[-12:]
    ct2, tag2 = full2[:-28], full2[-28:-12]
    t1 = int.from_bytes(tag1, "little")
    t2 = int.from_bytes(tag2, "little")
    delta = (t1 - t2) % (1 << 128)

    Fp = GF(P)
    R = PolynomialRing(Fp, "r")
    P1, P2 = poly(ct1, R), poly(ct2, R)

    found = None
    for k in range(-10, 11):
        W = delta + k * (1 << 128)
        if not (-P < W < P):
            continue
        f = P1 - P2 - Fp(W)
        for root, _ in f.roots():
            r = int(root)
            if r != (r & CLAMP):
                continue
            a1 = int(P1(Fp(r)))
            s_val = (t1 - a1) % (1 << 128)
            a2 = int(P2(Fp(r)))
            if (a2 + s_val) % (1 << 128) == t2:
                found = (r, s_val)
                break
        if found:
            break
    assert found, "r,s not recovered"
    r, s_val = found

    keystream = bytes(a ^ b for a, b in zip(pt1, ct1))
    ct_goal = bytes(g ^ k for g, k in zip(GOAL, keystream))
    ag = int(poly(ct_goal, R)(Fp(r)))
    tag_g = ((ag + s_val) % (1 << 128)).to_bytes(16, "little")
    forged = (ct_goal + tag_g + nonce).hex()

    s.sendall(forged.encode() + b"\n")
    resp = recv_until(s, "}") or ""
    m = re.search(r"(academy|picoCTF)\{[^}]*\}", resp)
    print("FLAG:", m.group(0) if m else resp)
    s.close()


if __name__ == "__main__":
    main()
