import re
import socket
import sys

# la cifra de: a Vigenere-ciphered English passage about the Bellaso/Vigenere
# cipher, with the flag embedded. The crib "Vigenere Cipher" -> "Bnretewp Cousex"
# (and "Ne iy" -> "It is") reveals the keyword FLAG. Letters are shifted; digits,
# underscores and braces pass through unchanged (key advances only on letters).
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("chatelaine.cylabacademy.net", 40918)
KEY = "FLAG"


def recv_all(s):
    s.settimeout(6)
    buf = b""
    try:
        while True:
            x = s.recv(65536)
            if not x:
                break
            buf += x
    except socket.timeout:
        pass
    return buf.decode("utf-8", errors="replace")


def vigenere_decrypt(text, key):
    out = []
    ki = 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            shift = ord(key[ki % len(key)]) - ord("A")
            out.append(chr((ord(ch) - base - shift) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    s = socket.create_connection((HOST, PORT), timeout=10)
    data = recv_all(s)
    s.close()
    plain = vigenere_decrypt(data, KEY)
    print(plain)
    m = re.search(r"academy\{[^}]*\}", plain, re.I)
    if m:
        print("\nFLAG:", m.group(0))


if __name__ == "__main__":
    main()
