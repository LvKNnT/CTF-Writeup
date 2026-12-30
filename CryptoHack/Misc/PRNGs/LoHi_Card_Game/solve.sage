# https://github.com/jvdsn/crypto-attacks/blob/master/attacks/lcg/parameter_recovery.py
from math import gcd
from sage.all import *
from pwn import *
import json

def attack(y, m=None, a=None, c=None):
    if m is None:
        assert len(y) >= 4, "At least 4 outputs are required to recover the modulus"
        for i in range(len(y) - 3):
            d0 = y[i + 1] - y[i]
            d1 = y[i + 2] - y[i + 1]
            d2 = y[i + 3] - y[i + 2]
            g = d2 * d0 - d1 * d1
            m = g if m is None else gcd(g, m)

    gf = Zmod(m)
    if a is None:
        assert len(y) >= 3, "At least 3 outputs are required to recover the multiplier"
        x0 = gf(y[0])
        x1 = gf(y[1])
        x2 = gf(y[2])
        a = int((x2 - x1) / (x1 - x0))

    if c is None:
        assert len(y) >= 2, "At least 2 outputs are required to recover the multiplier"
        x0 = gf(y[0])
        x1 = gf(y[1])
        c = int(x1 - a * x0)

    return m, a, c

VALUES = ['Ace', 'Two', 'Three', 'Four', 'Five', 'Six',
          'Seven', 'Eight', 'Nine', 'Ten', 'Jack', 'Queen', 'King']
SUITS = ['Clubs', 'Hearts', 'Diamonds', 'Spades']

def card_to_int(card):
    value, suit = card.split(' of ')
    value_index = VALUES.index(value)
    suit_index = SUITS.index(suit)
    return suit_index * 13 + value_index

def int_to_card(n):
    n = n % 52
    suit_index = n // 13
    value_index = n % 13
    return f"{VALUES[value_index]} of {SUITS[suit_index]}"

def b52_to_int(inp):
    res = 0
    mult = 1
    for num in inp:
        res += num * mult
        mult *= 52
    
    return res

def rebase(n, b=52):
    if n < b:
        return [n]
    else:
        return [n % b] + rebase(n//b, b)

def compare_cards(card1, card2):
    value1, suit1 = card1.split(' of ')
    value2, suit2 = card2.split(' of ')

    if VALUES.index(value1) == VALUES.index(value2):
        if SUITS.index(suit1) == SUITS.index(suit2):
            return True
        return SUITS.index(suit1) > SUITS.index(suit2)
    return VALUES.index(value1) < VALUES.index(value2)

def extract_num_dealt(msg):
    match = re.search(r"reshuffle the deck after (\d+) rounds", msg)
    if match:
        return int(match.group(1))
    return None

HOST = "socket.cryptohack.org"
PORT = 13383

io = remote(HOST, PORT)

log.info("Starting the game...")

def request_gen_cycle(num_deals, prev_output):
    # pre-process output
    if num_deals is None:
        out = json.loads(io.recvline().decode())
        # print(out)

        # extract num_dealt
        num_deals = extract_num_dealt(out["msg"])
        if num_deals is None:
            raise Exception("Couldn't extract num_deals")
        
        if "hand" not in out:
            raise Exception("No hand in output")
        if prev_output is None:
            prev_output = card_to_int(out["hand"])
    print(num_deals)

    # collect outputs for calculate LCG parameters
    outputs = []
    outputs.append(prev_output)

    for _ in range(num_deals):
        inp = {
            "choice" : "low"
        }
        io.sendline(json.dumps(inp).encode())
        out = json.loads(io.recvline().decode())
        # print(out)

        if "hand" not in out:
            raise Exception("No hand in output")
        outputs.append(card_to_int(out["hand"]))
        
    prev_output = outputs.pop()
    print("Outputs:", outputs)
    return num_deals, prev_output, outputs[::-1] # reverse to get the correct order

def request_solve_cycle(num_deals, prev_output, inp_rebased, starting_pts):
        # pre-process output
    if num_deals is None:
        raise Exception("num_deals is None in solve cycle")
    print(num_deals)

    # collect outputs for calculate LCG parameters
    outputs = []

    if prev_output is None:
        raise Exception("prev_output is None in solve cycle")
    outputs.append(prev_output)
    inp_rebased = inp_rebased[::-1]
    for i in inp_rebased[starting_pts:]:
        guess_str = "high" if compare_cards(int_to_card(outputs[-1]), int_to_card(i)) else "low"
        print(f"Guessing {guess_str} for card {int_to_card(outputs[-1])} against {int_to_card(i)}")
        inp = {
            "choice" : guess_str
        }
        io.sendline(json.dumps(inp).encode())
        out = json.loads(io.recvline().decode())
        print(out)

        if "hand" not in out:
            raise Exception("No hand in output")
        outputs.append(card_to_int(out["hand"]))
        
    prev_output = outputs.pop()
    print("Outputs:", outputs)
    return num_deals, prev_output, outputs[::-1] # reverse to get the correct order

try:
    # For each card cycle
    num_deals = None
    prev_output = None
    output_to_solve = []
    for _ in range(3):
        num_deals, prev_output, output = request_gen_cycle(num_deals, prev_output)
        output_to_solve.append(b52_to_int(output))
    print("Outputs to solve:", output_to_solve)

    m = 2**61 - 1
    m, a, c = attack(output_to_solve, m=m)
    print(f"Recovered LCG parameters: m={m}, a={a}, c={c}")

    # Now solve the cycles
    first_time = False
    while True:
        next_value = (a * output_to_solve[-1] + c) % m
        output_to_solve.append(next_value)
        print(output_to_solve)
        print(next_value)
        print(rebase(next_value))
        starting_pts = 1 if first_time == False else 0
        num_deals, prev_output, output = request_solve_cycle(num_deals, prev_output, rebase(next_value), starting_pts)
        first_time = True


except Exception as e:
    print(e)
    exit(1)

io.close()
exit(0)