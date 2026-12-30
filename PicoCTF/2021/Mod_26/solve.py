import codecs
from pathlib import Path

HERE = Path(__file__).parent

print(codecs.decode((HERE / "values.txt").read_text().strip(), "rot13"))
