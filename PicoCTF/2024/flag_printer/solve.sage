# ==================== LIBRARIES ====================

from pathlib import Path

from sage.all import *


# ==================== CHALLENGE MODULES ====================

# None. The generator script only documents the challenge.


# ==================== HOST / PORT ====================

# Offline challenge.
HOST = None
PORT = None

HERE = Path(__file__).parent


# ==================== SUB ====================

def product_tree(polys):
    """Levels of pairwise products, leaves first."""
    levels = [polys]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        levels.append([cur[i] * cur[i + 1] if i + 1 < len(cur) else cur[i] for i in range(0, len(cur), 2)])
    return levels


# ==================== ATTACK ====================

def attack(xs, ys, mod):
    """Fast Lagrange interpolation, O(n log^2 n) instead of solving a Vandermonde system."""
    R = PolynomialRing(GF(mod), "x")
    x = R.gen()
    levels = product_tree([x - a for a in xs])
    # Evaluate M'(x_i) by pushing remainders down the tree
    rem = [levels[-1][0].derivative()]
    for level in reversed(levels[:-1]):
        rem = [rem[i // 2] % poly for i, poly in enumerate(level)]
    # Combine y_i / M'(x_i) back up the tree
    cur = [R(y / r[0]) for y, r in zip(map(GF(mod), ys), rem)]
    for level in levels[:-1]:
        cur = [cur[i] * level[i + 1] + cur[i + 1] * level[i] if i + 1 < len(cur) else cur[i]
               for i in range(0, len(cur), 2)]
    return cur[0]


# ==================== CORE ====================

def main():
    pts = [tuple(map(int, l.split())) for l in (HERE / "encoded.txt").read_text().splitlines()]
    f = attack([a for a, _ in pts], [b for _, b in pts], 7514777789)
    data = bytes(int(f[i]) for i in range(len(pts) - 1))
    (HERE / "output.bmp").write_bytes(data)
    print("wrote output.bmp", len(data), data[:2])


if __name__ == "__main__":
    main()
