from pwn import *
from Crypto.Util.number import *

# LOCAL
CHALL_CMD = ["py", "not_my_fault_1.py"]

# REMOTE
remote_connection = "nc mercury.picoctf.net 26695".split()

def start_proc():
    if args.REMOTE:
        return remote(remote_connection[1], int(remote_connection[2]))
    else:
        return process(CHALL_CMD)

def try_e(e, N):
    m = 123456789 # random message

    for dp in range(1, 1 << 20):
        g = GCD(pow(m, e * dp, N) - m, N)
        if g != 1 and g != N:
            p = g
            q = N // g
            return p, q
    return None


def solve():
    io = start_proc()

    # Solve PoW
    pow_prefix = io.recvline_contains(b'Enter a string that starts with').decode()
    prefix = pow_prefix.split('"')[1]
    suffix = pow_prefix.split('these six hex digits: ')[1].strip()

    for i in range(100000000):
        attempt = f"{prefix}{i:03d}"
        attempt_hash = hashlib.md5(attempt.encode()).hexdigest()
        if attempt_hash.endswith(suffix):
            io.sendline(attempt)
            break

    # Fault attack on RSA
    n_line = io.recvline_contains(b'Public Modulus :').decode()
    print(f"n line: {n_line}")
    n = int(n_line.split(': ')[1].strip())

    clue_line = io.recvline_contains(b'Clue :').decode()
    print(f"Clue line: {clue_line}")
    e_clue = int(clue_line.split(': ')[1].strip())

    result = try_e(e_clue, n)
    if result:
        p, q = result
        print(f"Found factors:\np = {p}\nq = {q}")
        io.sendline(str(p + q).encode())

        flag_line = io.recvline_contains(b'picoCTF{').decode()
        print(f"Flag: {flag_line.strip()}")
    else:
        print("Failed to factor n.")

    io.close()



if __name__ == "__main__":
    solve()