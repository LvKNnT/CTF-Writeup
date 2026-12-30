# ==================== LIBRARIES ====================

from pathlib import Path


# ==================== CHALLENGE MODULES ====================

# No challenge-specific helper modules are required.


# ==================== HOST / PORT ====================

HOST = None
PORT = None


# ==================== SUB ====================

def caesar_decrypt(ciphertext, shift):
    """Decrypt uppercase ASCII while preserving spaces and punctuation."""
    plaintext = []
    for character in ciphertext:
        if "A" <= character <= "Z":
            value = (ord(character) - ord("A") - shift) % 26
            plaintext.append(chr(value + ord("A")))
        else:
            plaintext.append(character)
    return "".join(plaintext)


# ==================== ATTACK ====================

def attack(ciphertext):
    return caesar_decrypt(ciphertext, shift=3)


# ==================== CORE ====================

def main():
    challenge_dir = Path(__file__).resolve().parent
    ciphertext = (challenge_dir / "encode.txt").read_text(encoding="utf-8").strip()
    plaintext = attack(ciphertext)

    print(f"ciphertext: {ciphertext}")
    print(f"plaintext:  {plaintext}")
    print(f"flag:       DH{{{plaintext.replace(' ', '_')}}}")


if __name__ == "__main__":
    main()
