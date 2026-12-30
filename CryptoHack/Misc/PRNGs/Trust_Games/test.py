from trunc_LCG import Breaker

a = 0x1337deadbeef
b = 0xb
m = 2**48

# Pt = [80249420642753, 13071752784186, 104429906588401, 148491269254410, 121645206239329, 212427256324250, 119663954983889, 278032956700202]
# y = [pt >> (48 - 8) for pt in Pt]
yy = "791d5e876ec16cfc"
yy_hex = int(yy,16)
y = []
for i in range(8):
    y.append((yy_hex >> (56 - 8*i)) & 0xff)
seed_recover = Breaker(seed=None, a=a, b=b, n=m, truncation=48-8)
print(seed_recover.break_lattice(y))
seed = seed_recover.break_lattice(y)[0]
seed_int = seed.as_long()
print(f"[+] Recovered Seed: {seed_int}")

# for _ in range(8):
#     seed_int = (a * seed_int + b) % m
#     print(seed_int)

y_list = []
for _ in range(8):
    print(seed_int)
    y_list.append(seed_int)

    y.pop()
    y  = [(seed_int >> (48 - 8)) & 0xff] + y
    seed_recover = Breaker(seed=None, a=a, b=b, n=m, truncation=48-8)
    seed = seed_recover.break_lattice(y)[0]
    seed_int = seed.as_long()

for y_l in y_list[::-1]:
    print(y_l)