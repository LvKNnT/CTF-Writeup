from pwn import *
from fastecdsa.curve import P256
from fastecdsa.point import Point
from Crypto.Util.number import inverse
import json

# --- Configuration ---
# If running locally:
# target = process(['python3', 'server.py'])
# If running remotely:
target = remote('socket.cryptohack.org', 13387)

# --- Elliptic Curve Parameters (P256) ---
CURVE = P256
p = CURVE.p
a = CURVE.a
b = CURVE.b
q_order = CURVE.q # Order of the curve

# --- Local RNG Clone ---
class LocalRNG:
    def __init__(self, seed, P, Q):
        self.seed = seed
        self.P = P
        self.Q = Q

    def next(self):
        t = self.seed
        s = (t * self.P).x
        self.seed = s
        r = (s * self.Q).x
        return r & (2**(8 * 30) - 1)

# Casino's fixed Point P (from source)
casino_x = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
casino_y = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
P = Point(casino_x, casino_y, curve=CURVE)

# --- Step 1: Craft Malicious Q ---
# We choose a secret scalar 'd' and set Q = d * P
d = 1
Q = d * P

# Send Q to the server
# The first request sets up the game but doesn't spin.
print("[*] Sending malicious point Q...")
target.recvuntil(b"one too.\n")
setup_payload = json.dumps({"x": hex(Q.x), "y": hex(Q.y)})
target.sendline(setup_payload.encode())

# Read the "Good evening... place your bet" message
print(f"[*] Setup Response: {target.recvline().decode().strip()}")

def collect_spins():
    # --- Step 2: Collect Spins to Recover State ---
    print("[*] Collecting spins to reconstruct internal state...")
    spins = []

    while True:
        # We place minimum bets on RED just to get the roulette output
        target.sendline(json.dumps({"choice": "RED"}).encode())
        
        resp = target.recvline()
        if not resp: break
        
        data = json.loads(resp.decode())
        
        if "spin" in data:
            spins.append(data["spin"])
        
        # "new croupier" message indicates the RNG batch just finished.
        # The spin we just received is the LAST chunk of the random value.
        if "new croupier" in data.get("msg", ""):
            print("[+] Batch complete. Croupier changed.")
            break

    print(f"[*] Collected {len(spins)} spins.")

    # --- Step 3: Reconstruct 'r' and Recover Seed ---
    # The server performs: self.spins = rebase(r). pop()
    # pop() takes from the end, so we received Most Significant Digits first.
    # r = spins[0]*37^k + spins[1]*37^(k-1) ...
    # We can reconstruct this using a rolling accumulator.

    r_rec = 0
    for s in spins:
        r_rec = r_rec * 37 + s

    print(f"[*] Reconstructed Random Truncated 'r': {hex(r_rec)}")

    return r_rec

r_rec = collect_spins()
r_rec_check = collect_spins()

# r is the lower 240 bits of the x-coordinate of Point R.
# We iterate the top 16 bits to find the full valid x-coordinate.
found_seed = None

print("[*] Brute-forcing top 16 bits...")
for top in range(65536):
    if top % 5000 == 0:
        print(f"[-] Trying top bits: {top}")

    # Candidate x-coordinate
    x_cand = (top << 240) | r_rec
    
    if x_cand >= p: continue
    
    found_seed = x_cand

    # double check with second r_rec
    rng_check = (found_seed * Q).x
    r_check = rng_check & (2**(8 * 30) - 1)
    if r_check != r_rec_check:
        found_seed = None
        continue

    found_seed = (found_seed * Q).x
    print(f"[+] Found Seed: {hex(found_seed)}")
    break

if found_seed is None:
    print("[-] Failed to recover seed.")
    exit()

# --- Step 4: Predict and Win ---
# We now have the seed that was pushed into the RNG *after* the previous batch.
# We can instantiate a local RNG clone to predict the future.
def rebase(n, b=37):
    if n < b:
        return [n]
    else:
        return [n % b] + rebase(n//b, b)

# We need a queue of predictions.
# The server logic is: generate r -> rebase -> pop from end.
# So we generate r, rebase, and the next spin is the *last* element of that list.
prediction_queue = []

print("[*] Draining the casino...")

while True:
    if not prediction_queue:
        # Generate new batch
        r_val = (Q * found_seed).x
        found_seed = r_val
        r_val = r_val & (2**(8 * 30) - 1)
        # Convert to spins and reverse (because server pops from end)
        print("[-] r_val: ", hex(r_val))
        batch = rebase(r_val)
        prediction_queue = list(batch) # We can just pop() from this list to match server
    
    # Get next winning number
    next_spin = prediction_queue.pop()
    
    # Send winning bet
    target.sendline(json.dumps({"choice": next_spin}).encode())
    
    # Check response
    resp = target.recvline()
    data = json.loads(resp.decode())
    print(data)
    
    if "flag" in data.get("msg", ""):
        print("\n" + "="*50)
        print(f"FLAG: {data['msg']}")
        print("="*50)
        break
        
    if "dollars" in data:
        print(f"Round: {data['round']} | Bet on: {next_spin} | Funds: {data['dollars']}")