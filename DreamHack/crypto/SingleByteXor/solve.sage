# ==================== LIBRARIES ====================

from pathlib import Path


# ==================== CHALLENGE MODULES ====================

# No challenge-specific helper modules are required.


# ==================== HOST / PORT ====================

HOST = None
PORT = None


# ==================== SUB ====================

def single_byte_xor(data, key):
    return bytes(byte ^ key for byte in data)


def is_flag_candidate(plaintext):
    return (
        plaintext.startswith(b"DH{")
        and plaintext.endswith(b"}")
        and all(0x20 <= byte <= 0x7e for byte in plaintext)
    )


# ==================== ATTACK ====================

def attack(ciphertext):
    candidates = []
    for key in range(256):
        plaintext = single_byte_xor(ciphertext, key)
        if is_flag_candidate(plaintext):
            candidates.append((key, plaintext))

    if len(candidates) != 1:
        raise ValueError(f"expected one flag candidate, found {len(candidates)}")
    return candidates[0]


# ==================== CORE ====================

def main():
    challenge_dir = Path(__file__).resolve().parent
    encoded = (challenge_dir / "DyingMessage").read_text(encoding="ascii").strip()
    ciphertext = bytes.fromhex(encoded)
    key, plaintext = attack(ciphertext)

    # Reapply XOR to verify that the recovered result reproduces the input.
    assert single_byte_xor(plaintext, key) == ciphertext

    print(f"key: 0x{key:02x}")
    print(f"flag: {plaintext.decode('ascii')}")


if __name__ == "__main__":
    main()
