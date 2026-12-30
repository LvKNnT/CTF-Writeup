import itertools, os, json
from tqdm import tqdm
from pwn import *
from sage.all import *

def l(s):
    return s[1:] + [sum(s[p] for p in [0, 1, 2, 7])]
def f(s):
    x = [s[v] for v in [0, 16, 32, 64, 96, 127]]
    _f = [[0, 1, 2, 3], [0, 1, 2, 4, 5], [0, 1, 2, 5], [0, 1, 2], [0, 1, 3, 4, 5], [0, 1, 3, 5], [0, 1, 3], [0, 1, 4], [0, 1, 5], [0, 2, 3, 4, 5], [0, 2, 3], [0, 3, 5], [1, 2, 3, 4, 5], [1, 2, 3, 4], [1, 2, 3, 5], [1, 2], [1, 3, 5], [1, 3], [1, 4], [1], [2, 4, 5], [2, 4], [2], [3, 4], [4, 5], [4], [5]]
    return sum(prod([x[v] for v in m]) for m in _f) + 1
def g(s):
    x = [s[v] for v in [0, 16, 32, 64, 96, 127]]
    _g = [[0, 1], [0, 2], [0, 5], [1, 2], [1, 4], [1, 5], [2, 4], [2], [4, 5], [5]]
    return sum(prod([x[v] for v in m]) for m in _g)

B = BooleanPolynomialRing(128, [f'k{i}bar' for i in range(128)])
kvars = list(B.gens())
s = vector(kvars)

Zg = []
s_ = list(s)
for _ in tqdm(range(256)):
    s_ = l(s_)
for _ in tqdm(range(18000)):
    Zg.append(g(s_))
    s_ = l(s_)

M = kvars + [prod(z) for z in Combinations(kvars, 2)]
M_sub = { k: i for i,k in enumerate(M) }
all_monoms = set()
G = []
for i,gi in tqdm(list(enumerate(Zg))):
    v = [0] * len(M)
    for k in gi.monomials():
        v[M_sub[k]] = 1
        all_monoms.add(k)
    G.append(tuple(v))

print('online from here...')

conn = remote('socket.cryptohack.org', 13404)
conn.recvline()
conn.sendline(json.dumps({'option': 'encrypt', 'plaintext': '00' * 2250}))
ct = bytes.fromhex(json.loads(conn.recvline().decode())['ciphertext'])
Z = list(map(int, ''.join(f'{c:08b}' for c in ct)))

Gf = Matrix(GF(2), [zg for i,zg in enumerate(G) if Z[i] == 1])
K = Gf.right_kernel()
Y = K.basis()[0]

KEY = [Y[M_sub[k]] for k in kvars]
KEYI = int(''.join(map(str, KEY)), 2)

conn.sendline(json.dumps({ 'option': 'get_flag', 'key': KEYI }))
print(conn.recvline().decode())
