import hashlib
import socket
import sys

# nc host port is printed when the instance launches; pass it on the command line
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("chatelaine.cylabacademy.net", 37483)

# The three stages each hand out a hash of a common password
ANSWERS = {
    "md5": "password123",       # 482c811da5d5b4bc6d497ffa98491e38
    "sha1": "letmein",          # b7a875fc1ea228b9061041b7cec4bd3c52ab3ce3
    "sha256": "qwerty098",      # 916e8c4f79b25028c9e467f1eb8eee6d6bbdff965f9928310ad30a8d88697745
}


def identify(h):
    """Pick the password whose hash matches, by digest length and value."""
    algos = {32: "md5", 40: "sha1", 64: "sha256"}
    algo = algos[len(h)]
    pw = ANSWERS[algo]
    assert getattr(hashlib, algo)(pw.encode()).hexdigest() == h, (algo, h)
    return pw


def main():
    s = socket.create_connection((HOST, PORT), timeout=10)
    s.settimeout(4)
    buf = ""
    import re
    while b"academy{" not in buf.encode():
        try:
            chunk = s.recv(4096).decode(errors="replace")
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        print(chunk, end="")
        m = re.search(r"([0-9a-f]{32,64})\b", chunk)
        if m and chunk.rstrip().endswith(":"):
            s.sendall(identify(m[1]).encode() + b"\n")
    print(re.search(r"academy\{[^}]*\}", buf)[0])


if __name__ == "__main__":
    main()
