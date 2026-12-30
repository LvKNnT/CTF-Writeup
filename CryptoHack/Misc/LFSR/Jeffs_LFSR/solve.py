import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# Fast Correlation Attack on Jeff's LFSR

# --- CHALLENGE DATA (Replace these with your actual output) ---
IV_HEX = "310c55961f7e45891022668eea77f805"
ENCRYPTED_FLAG_HEX = "2aa92761b36a4aad9a578d6cd7a62c52ba0709cb560c0ecff33a09e4af43bff0a1c865023bf28b387df91d6319f0e103d39dda88a88c14cfcec94c8ad02a6fb3152a4466c1a184f69184349e576d8950cac0a5b58bf30e67e5269883596a33a6"
STREAM = [1, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 1, 0, 1, 1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 1, 1, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 1, 1]

class FastLFSR:
    def __init__(self, key_bits, taps, size):
        self.state = key_bits[:]
        self.taps = [size - t for t in taps]
    
    def clock(self):
        b = self.state[0]
        new_bit = 0
        for p in self.taps:
            new_bit ^= self.state[p]
        self.state = self.state[1:] + [new_bit]
        return b

def get_correlation(expected_stream, key_int, taps, size):
    key_bits = [int(i) for i in list(f"{{:0{size}b}}".format(key_int))]
    lfsr = FastLFSR(key_bits, taps, size)
    matches = 0
    for i in range(len(expected_stream)):
        if lfsr.clock() == expected_stream[i]:
            matches += 1
    return matches / len(expected_stream)

print("[*] Starting correlation attack...")

# 1. Crack LFSR 2 (23 bits - ~8.3 million iterations)
print("[*] Cracking LFSR 2 (23 bits)...")
best_lfsr2_key = 0
for k in range(2**23):
    corr = get_correlation(STREAM, k, [23, 22, 20, 18], 23)
    if corr > 0.70:
        best_lfsr2_key = k
        print(f"[+] Found LFSR 2 Key: {k} (Corr: {corr:.2f})")
        break

# 2. Crack LFSR 1 (27 bits - potentially long, might need optimization or early exit)
print("[*] Cracking LFSR 1 (27 bits)...")
best_lfsr1_key = 0
for k in range(2**27):
    corr = get_correlation(STREAM, k, [27, 26, 25, 22], 27)
    if corr > 0.70:
        best_lfsr1_key = k
        print(f"[+] Found LFSR 1 Key: {k} (Corr: {corr:.2f})")
        break

# 3. Crack LFSR 0 (19 bits) using the known 1 and 2
print("[*] Cracking LFSR 0 (19 bits)...")
for k0 in range(2**19):
    # Combine into the full 69-bit key
    # Structure: [L0 (19)] [L1 (27)] [L2 (23)]
    full_key = (k0 << (27 + 23)) | (best_lfsr1_key << 23) | best_lfsr2_key
    
    # Verify the exact stream
    key_bits = [int(i) for i in list("{:069b}".format(full_key))]
    l0 = FastLFSR(key_bits[:19], [19, 18, 17, 14], 19)
    l1 = FastLFSR(key_bits[19:46], [27, 26, 25, 22], 27)
    l2 = FastLFSR(key_bits[46:], [23, 22, 20, 18], 23)
    
    match = True
    for i in range(len(STREAM)):
        b0, b1, b2 = l0.clock(), l1.clock(), l2.clock()
        out = b1 if b0 else b2
        if out != STREAM[i]:
            match = False
            break
    
    if match:
        print(f"[!] FULL KEY FOUND: {full_key}")
        
        # Final Decryption
        sha1 = hashlib.sha1()
        sha1.update(str(full_key).encode('ascii'))
        aes_key = sha1.digest()[:16]
        cipher = AES.new(aes_key, AES.MODE_CBC, bytes.fromhex(IV_HEX))
        flag = unpad(cipher.decrypt(bytes.fromhex(ENCRYPTED_FLAG_HEX)), 16)
        print(f"[+] FLAG: {flag.decode()}")
        break