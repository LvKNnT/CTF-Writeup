from pwn import *
from Crypto.Cipher import AES
from Crypto.Util.number import long_to_bytes, bytes_to_long
from sage.all import *
import json
from trunc_LCG import Breaker

# LCG Parameters
A = 0x1337deadbeef
B = 0xb
M = 2**48

def solve():
    # 1. Connect
    io = remote('socket.cryptohack.org', 13396) 
    
    # 2. Receive Initial Junk
    io.recvuntil(b"reward.\n")
    
    # 3. Request Challenge
    req = {
        "option": "get_a_challenge"
    }
    io.sendline(json.dumps(req).encode())
    
    resp = eval(io.recvline().decode())
    plaintext_hexstring = resp['plaintext']
    plaintext_hex = int(plaintext_hexstring, 16)
    iv_hexstring = resp['IV']
    iv_hex = int(iv_hexstring, 16)
    
    print(f"[+] Received Plaintext: {plaintext_hexstring}")
    print(f"[+] Received IV: {iv_hexstring}")
    
    # retrieve the first 8 byte of key using pt
    y = []
    for i in range(8):
        y.append((plaintext_hex >> (56 - 8*i)) & 0xff)
    pt_state_refresh_recover = Breaker(seed=None, a=A, b=B, n=M, truncation=48-8)
    pt_state_refresh = pt_state_refresh_recover.break_lattice(y)[0].as_long()

    print(f"[+] Recovered Plaintext State Refresh: {pt_state_refresh}")
    for _ in range(8):
        pt_state_refresh = (A * pt_state_refresh + B) % M
        print(pt_state_refresh)

    # merge first 8 bytes of key
    key = 0
    for _ in range(8):
        pt_state_refresh = (A * pt_state_refresh + B) % M
        key = (key << 8) | (pt_state_refresh >> 40)


    # retrieve the second 8 byte of iv using iv
    y = []
    for i in range(8):
        y.append((iv_hex >> (56 + 64 - 8*i)) & 0xff)
    iv_state_refresh_recover = Breaker(seed=None, a=A, b=B, n=M, truncation=48-8)
    iv_state_refresh = iv_state_refresh_recover.break_lattice(y)[0].as_long()

    print(f"[+] Recovered IV State Refresh: {iv_state_refresh}")
    key_state_list = []
    for _ in range(8):
        key_state_list.append(iv_state_refresh)

        y.pop()
        y  = [(iv_state_refresh >> (48 - 8)) & 0xff] + y
        iv_state_refresh_recover = Breaker(seed=None, a=A, b=B, n=M, truncation=48-8)
        iv_state_refresh = iv_state_refresh_recover.break_lattice(y)[0].as_long()

    for state in key_state_list[::-1]:
        print(state)

    # merge first 8 bytes of key
    for state in key_state_list[::-1]:
        key = (key << 8) | (state >> 40)

    print(f"[+] Recovered Key: {key:x}")
    
    full_key = long_to_bytes(key)
    print(f"[+] Full Key: {full_key.hex()}")
    
    # 6. Encrypt and Validate
    cipher = AES.new(full_key, AES.MODE_CBC, long_to_bytes(iv_hex))
    my_ct = cipher.encrypt(long_to_bytes(plaintext_hex,16))
    
    val_req = '{"option": "validate", "ciphertext": "' + my_ct.hex() + '"}'
    io.sendline(val_req.encode())
    
    final = io.recvline().decode()
    print(f"\n[+] SERVER RESPONSE: {final}")

if __name__ == "__main__":
    solve()