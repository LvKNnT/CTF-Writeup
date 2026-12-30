import string
from pathlib import Path

HERE = Path(__file__).parent

key, text = (HERE / "message.txt").read_text().split("\n", 1)
key = key.strip()
table = str.maketrans(key + key.lower(), string.ascii_uppercase + string.ascii_lowercase)
print(text.translate(table).strip())
