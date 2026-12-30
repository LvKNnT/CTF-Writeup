# ==================== LIBRARIES ====================

from pathlib import Path

from sage.all import *


# ==================== CHALLENGE MODULES ====================

# None. encryption.py only generates the challenge.


# ==================== HOST / PORT ====================

# Offline challenge.
HOST = None
PORT = None


# ==================== SUB ====================

def parse(path):
    """Read the `name = value` lines of message.txt."""
    return dict(line.split(" = ") for line in path.read_text().splitlines() if " = " in line)


# ==================== ATTACK ====================

def attack(p, A, b, enc):
    """The client secret b is published, so the shared key is A^b mod p."""
    key = int(power_mod(A, b, p) % 256)
    return bytes(x ^^ key for x in enc)  # ^^ is XOR in Sage


# ==================== CORE ====================

def main():
    data = parse(Path(__file__).parent / "message.txt")
    flag = attack(
        Integer(data["p"]),
        Integer(data["A"]),
        Integer(data["b"]),
        bytes.fromhex(data["enc"]),
    )
    print(flag.decode())


if __name__ == "__main__":
    main()
