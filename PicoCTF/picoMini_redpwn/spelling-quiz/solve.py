import zipfile
from pathlib import Path

with zipfile.ZipFile(Path(__file__).parent / "public.zip") as z:
    flag = z.read("public/flag.txt").decode().strip()
    words = z.read("public/study-guide.txt").decode().split()

# Same substitution for both files. This phrase fits the flag's word pattern...
crib = "perhaps_the_dog_jumped_over_was_just_tired"
table = {}
for c, p in zip(flag, crib, strict=True):
    assert table.setdefault(c, p) == p
assert len(set(table.values())) == len(table)
print(flag.translate(str.maketrans(table)))

# ...and the study guide confirms it: fully mapped words must be real spelling words
known = [w for w in words if set(w) <= set(table)]
print(len(known), [w.translate(str.maketrans(table)) for w in known[:12]])
