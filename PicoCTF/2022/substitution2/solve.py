from pathlib import Path

text = (Path(__file__).parent / "message.txt").read_text()
# No spaces here, but doubled letters and repeats pin down the opening
crib = ("thereexistseveralotherwellestablishedhighschoolcomputersecuritycompetitions"
        "includingcyberpatriotanduscyberchallengethesecompetitionsfocusprimarilyon"
        "systemsadministrationfundamentalswhichareveryusefulandmarketableskills")
table = {}
for i, (c, p) in enumerate(zip(text, crib)):
    assert table.setdefault(c, p) == p, f"crib does not fit at {i}"
print("".join(table.get(c.lower(), "?" if c.isalpha() else c).upper() if c.isupper()
              else table.get(c, "?" if c.isalpha() else c) for c in text))
