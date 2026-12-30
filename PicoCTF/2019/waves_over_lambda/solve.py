import itertools
import re
import socket
import sys

# waves over lambda: monoalphabetic substitution over an English passage, random
# key per connection. Two reliable cribs pin almost the whole key:
#   header line 1  == "congrats here is your flag"
#   header line 2 flag always begins "frequency_is_c_over_lambda_"
# That leaves only a handful of (rare) letters, brute-forced over the English body.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 47884)
CRIB1 = "congrats here is your flag"
CRIB2 = "frequency_is_c_over_lambda_"
ALPHA = "abcdefghijklmnopqrstuvwxyz"
# English bigram frequencies (%) -- enough to score a monoalphabetic decrypt and
# resolve even the rare letters that word lists miss.
BIGRAMS = {
    "th": 3.9, "he": 3.5, "in": 2.4, "er": 2.0, "an": 2.0, "re": 1.9, "on": 1.8,
    "at": 1.5, "en": 1.5, "nd": 1.5, "ti": 1.4, "es": 1.3, "or": 1.3, "te": 1.2,
    "of": 1.2, "ed": 1.2, "is": 1.1, "it": 1.1, "al": 1.1, "ar": 1.1, "st": 1.1,
    "to": 1.1, "nt": 1.0, "ng": 0.95, "se": 0.93, "ha": 0.93, "as": 0.87, "ou": 0.87,
    "io": 0.83, "le": 0.83, "ve": 0.83, "co": 0.79, "me": 0.79, "de": 0.76, "hi": 0.76,
    "ri": 0.73, "ro": 0.73, "ic": 0.70, "ne": 0.69, "ea": 0.69, "ra": 0.69, "ce": 0.65,
    "li": 0.62, "ch": 0.60, "ll": 0.58, "be": 0.58, "ma": 0.57, "si": 0.55, "om": 0.55,
    "ur": 0.54, "ca": 0.53, "el": 0.53, "ta": 0.53, "la": 0.53, "ns": 0.51, "di": 0.50,
    "fo": 0.49, "ho": 0.48, "pe": 0.47, "ec": 0.47, "pr": 0.46, "ag": 0.42, "no": 0.42,
    "us": 0.42, "wa": 0.41, "wi": 0.41, "et": 0.41, "em": 0.40, "ac": 0.40, "ll": 0.58,
    "ap": 0.36, "up": 0.33, "pp": 0.20, "ck": 0.25, "ke": 0.26, "ki": 0.16, "ow": 0.25,
    "wh": 0.26, "ad": 0.35, "by": 0.23, " ": 0.0,
}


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
    return buf.decode(errors="replace")


def score(text):
    return sum(BIGRAMS.get(text[i:i + 2], 0.0) for i in range(len(text) - 1))


def main():
    s = socket.create_connection((HOST, PORT), timeout=10)
    data = recv_all(s)
    s.close()
    lines = [ln.strip() for ln in data.splitlines() if ln.strip() and set(ln.strip()) != {"-"}]
    # header line = "congrats here is your flag - <cipher flag>"; rest is the body
    header = lines[0]
    crib_part, cipher_flag = (p.strip() for p in header.split(" - ", 1))
    body = "\n".join(lines[1:])

    key = {}
    for c, p in list(zip(crib_part, CRIB1)) + list(zip(cipher_flag, CRIB2)):
        if c.isalpha() and p.isalpha():
            key[c] = p

    rem_c = [c for c in ALPHA if c not in key]
    rem_p = [p for p in ALPHA if p not in key.values()]
    best, best_sc = None, -1
    for perm in itertools.permutations(rem_p):
        k = dict(key, **dict(zip(rem_c, perm)))
        sc = score("".join(k.get(c, c) for c in body))
        if sc > best_sc:
            best, best_sc = k, sc

    flag = "".join(best.get(c, c) for c in cipher_flag)
    print("FLAG: academy{" + flag + "}")


if __name__ == "__main__":
    main()
