from pathlib import Path

text = (Path(__file__).parent / "message.txt").read_text()
# Case, spaces and punctuation survive, so the opening sentences can be guessed word by word
crib = ("CTFs (short for capture the flag) are a type of computer security competition. "
        "Contestants are presented with a set of challenges which test their creativity, "
        "technical (and googling) skills, and problem-solving ability.")
table = {}
for c, p in zip(text.lower(), crib.lower()):
    assert table.setdefault(c, p) == p, "crib does not fit"
# One letter only occurs inside the flag: FRE?UENCY
missing = {c for c in text.lower() if c.isalpha() and c not in table}
assert len(missing) == 1 and "q" not in table.values()
table[missing.pop()] = "q"
print("".join(table.get(c.lower(), "?" if c.isalpha() else c).upper() if c.isupper()
              else table.get(c, "?" if c.isalpha() else c) for c in text))
