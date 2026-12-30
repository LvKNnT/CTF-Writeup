import codecs
from pathlib import Path

HERE = Path(__file__).parent

users = (HERE / "leak/usernames.txt").read_text().split("\n")
passwords = (HERE / "leak/passwords.txt").read_text().split("\n")
print(codecs.decode(passwords[users.index("cultiris")], "rot13"))
