import base64
from pathlib import Path

here = Path(__file__).parent
image = (here / "image.jpg").read_bytes()
ciphertext = (here / "flag.enc").read_bytes()

# The private key is hex-encoded in the JPEG comment (FFFE) segment.
start = image.index(b"\xff\xfe") + 2
length = int.from_bytes(image[start:start + 2], "big")  # includes the 2 length bytes
comment = image[start + 2:start + length].decode().strip("\x00 \r\n")
pem = bytes.fromhex(comment).decode()


def read_tlv(data, pos=0):
    """Read one DER element, returning (tag, value, next position)."""
    tag, size, pos = data[pos], data[pos + 1], pos + 2
    if size & 0x80:
        count = size & 0x7F
        size, pos = int.from_bytes(data[pos:pos + count], "big"), pos + count
    return tag, data[pos:pos + size], pos + size


def elements(sequence):
    pos = 0
    while pos < len(sequence):
        tag, value, pos = read_tlv(sequence, pos)
        yield tag, value


der = base64.b64decode("".join(l for l in pem.splitlines() if "-----" not in l))
fields = list(elements(read_tlv(der)[1]))
if fields[1][0] == 0x30:  # PKCS#8 wrapper: unwrap the inner PKCS#1 key
    fields = list(elements(read_tlv(fields[2][1])[1]))

# PKCS#1: version, n, e, d, p, q, ...
n, e, d = (int.from_bytes(value, "big") for _, value in fields[1:4])

padded = pow(int.from_bytes(ciphertext, "big"), d, n).to_bytes((n.bit_length() + 7) // 8, "big")
assert padded[:2] == b"\x00\x02", "not PKCS#1 v1.5 padding"
print(padded[padded.index(b"\x00", 2) + 1:].decode())
