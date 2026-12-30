import base64
from pathlib import Path

HERE = Path(__file__).parent

data = base64.b64decode((HERE / "enc_flag").read_text().strip())
data = base64.b64decode(data.decode().strip()[2:-1])  # strip the literal b'...'
text = data.decode().strip()


def caesar(s, k):
    return "".join(
        chr((ord(c) - b + k) % 26 + b) if c.isalpha() else c
        for c in s
        for b in [65 if c.isupper() else 97]
    )


for k in range(26):
    if caesar(text, k).startswith("academy{"):
        print(caesar(text, k))
