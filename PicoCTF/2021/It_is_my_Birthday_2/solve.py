import hashlib
import os
import re
import sys
import urllib.request

# It is my Birthday... again!: upload two different valid PDFs with the same SHA-1
# ending in invite.pdf's last 1000 bytes. SHA-1 is broken (SHAttered): take the two
# published colliding PDFs and append invite's last 1000 bytes to both -- Merkle-
# Damgard keeps the collision (equal state + equal length) while fixing the tail.
BASE = os.path.dirname(os.path.abspath(__file__))
FILES = os.path.join(BASE, "files")
SHATTERED = {
    "shattered-1.pdf": "https://shattered.io/static/shattered-1.pdf",
    "shattered-2.pdf": "https://shattered.io/static/shattered-2.pdf",
}


def ensure(name, url):
    path = os.path.join(FILES, name)
    if not os.path.exists(path):
        urllib.request.urlretrieve(url, path)
    return open(path, "rb").read()


def build():
    s1 = ensure("shattered-1.pdf", SHATTERED["shattered-1.pdf"])
    s2 = ensure("shattered-2.pdf", SHATTERED["shattered-2.pdf"])
    tail = open(os.path.join(FILES, "invite.pdf"), "rb").read()[-1000:]
    a, b = s1 + tail, s2 + tail
    open(os.path.join(FILES, "party1.pdf"), "wb").write(a)
    open(os.path.join(FILES, "party2.pdf"), "wb").write(b)
    assert a != b
    assert hashlib.sha1(a).hexdigest() == hashlib.sha1(b).hexdigest()
    assert a[-1000:] == b[-1000:] == tail
    print("built colliding pair, sha1:", hashlib.sha1(a).hexdigest())
    return a, b


def upload(base_url, a, b):
    import io
    boundary = "----birthday2boundary"
    body = io.BytesIO()

    def part(name, data):
        body.write(f"--{boundary}\r\n".encode())
        body.write(f'Content-Disposition: form-data; name="{name}"; filename="{name}.pdf"\r\n'.encode())
        body.write(b"Content-Type: application/pdf\r\n\r\n")
        body.write(data)
        body.write(b"\r\n")

    part("file1", a)
    part("file2", b)
    body.write(f"--{boundary}--\r\n".encode())
    req = urllib.request.Request(
        base_url.rstrip("/") + "/upload", data=body.getvalue(),
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    try:
        resp = urllib.request.urlopen(req)
    except urllib.error.HTTPError as e:
        resp = e
    cookie = resp.headers.get("Set-Cookie", "")
    print("status:", resp.status)
    m = re.search(r"session=([^;]+)", cookie)
    if m:
        import base64
        payload = m.group(1).split(".")[0]
        data = base64.urlsafe_b64decode(payload + "==" * (-len(payload) % 4))
        fm = re.search(rb"(academy|picoCTF)\{[^}]*\}", data)
        print("FLAG:", fm.group(0).decode() if fm else data)


def main():
    a, b = build()
    if len(sys.argv) > 1:
        upload(sys.argv[1], a, b)   # e.g. http://chatelaine.cylabacademy.net:37296


if __name__ == "__main__":
    main()
