import subprocess
from pathlib import Path

HERE = Path(__file__).parent

subprocess.run(["steghide", "extract", "-sf", str(HERE / "atbash.jpg"), "-p", "", "-xf", "/tmp/hide_to_see.txt", "-f"],
               check=True, capture_output=True)
text = Path("/tmp/hide_to_see.txt").read_text().strip()
print(text)
print("".join(chr(219 - ord(c)) if c.islower() else chr(155 - ord(c)) if c.isupper() else c for c in text))
