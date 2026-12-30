import base64
import re
from pathlib import Path

HERE = Path(__file__).parent

pem = (HERE / "readmycert.csr").read_text()
der = base64.b64decode("".join(l for l in pem.splitlines() if "-----" not in l))
print(re.search(rb"academy\{.*?\}", der)[0].decode())
