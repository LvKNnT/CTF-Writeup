# ==================== LIBRARIES ====================

from pathlib import Path


# ==================== CHALLENGE MODULES ====================

# No challenge-specific helper modules are required.


# ==================== HOST / PORT ====================

HOST = None
PORT = None


# ==================== SUB ====================

def parse_ciphertext(encoded_text):
    """Convert the challenge's hexadecimal text into encrypted bytes."""
    return bytes.fromhex(encoded_text.strip())


# ==================== ATTACK ====================

def attack(ciphertext):
    # Adding 128 modulo 256 is its own inverse, and is equivalent to XOR 0x80.
    return bytes(byte ^ 0x80 for byte in ciphertext)


# ==================== CORE ====================

def main():
    challenge_dir = Path(__file__).resolve().parent
    encoded_text = (challenge_dir / "encfile").read_text(encoding="utf-8")
    ciphertext = parse_ciphertext(encoded_text)
    plaintext = attack(ciphertext)

    output_path = challenge_dir / "flag.png"
    output_path.write_bytes(plaintext)

    if not plaintext.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("decrypted output does not have a valid PNG signature")

    print(f"wrote {len(plaintext)} bytes to {output_path}")
    print(f"magic: {plaintext[:8].hex()}")


if __name__ == "__main__":
    main()
