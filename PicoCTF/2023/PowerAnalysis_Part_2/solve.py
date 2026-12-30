import re
import zipfile
from pathlib import Path

import numpy as np

HERE = Path(__file__).parent


def make_sbox():
    """AES S-box from its definition: inverse in GF(2^8), then the affine map."""
    exp, log, x = [0] * 255, {}, 1
    for i in range(255):
        exp[i], log[x] = x, i
        x ^= (x << 1) ^ (0x11B if x & 0x80 else 0)
    box = []
    for v in range(256):
        inv = exp[-log[v] % 255] if v else 0
        r = 0x63
        for s in range(5):
            r ^= (inv << s | inv >> (8 - s)) & 0xFF
        box.append(r)
    return np.array(box)


pts, traces = [], []
with zipfile.ZipFile(HERE / "traces.zip") as z:
    for name in sorted(z.namelist()):
        if name.endswith(".txt"):
            text = z.read(name).decode()
            pts.append(list(bytes.fromhex(re.search(r"Plaintext: (\w+)", text)[1])))
            traces.append([int(v) for v in re.search(r"\[(.*)\]", text)[1].split(",")])
pts, T = np.array(pts), np.array(traces, float)
T = (T - T.mean(0)) / T.std(0)
print(T.shape)

SBOX = make_sbox()
HW = np.array([bin(v).count("1") for v in range(256)])
key = []
for i in range(16):
    # rows: key guesses, columns: traces
    model = HW[SBOX[pts[:, i][None, :] ^ np.arange(256)[:, None]]].astype(float)
    model = (model - model.mean(1, keepdims=True)) / model.std(1, keepdims=True)
    peak = np.abs(model @ T / len(T)).max(1)
    rank = np.argsort(peak)[::-1]
    key.append(int(rank[0]))
    print(f"byte {i:2}: {rank[0]:02x} |r|={peak[rank[0]]:.3f}  runner-up {rank[1]:02x} |r|={peak[rank[1]]:.3f}")
print("academy{" + bytes(key).hex() + "}")
