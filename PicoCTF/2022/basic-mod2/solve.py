import string
from pathlib import Path

HERE = Path(__file__).parent

charset = " " + string.ascii_uppercase + string.digits + "_"
nums = map(int, (HERE / "message.txt").read_text().split())
print("academy{" + "".join(charset[pow(n, -1, 41)] for n in nums) + "}")
