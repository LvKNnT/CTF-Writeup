# ReadMyCert Writeup

## Summary

A PEM certificate signing request, `readmycert.csr`, carries the flag in its subject.

Flag:

```text
academy{read_mycert_d5121f1c}
```

## Triage

The file starts with `-----BEGIN CERTIFICATE REQUEST-----`. A CSR is Base64-encoded DER, and its subject fields are stored as plain text.

## Solve Path

OpenSSL prints the subject directly:

```bash
openssl req -in readmycert.csr -noout -subject
```

```text
subject=CN=academy{read_mycert_d5121f1c}, name=ctfPlayer
```

`solve.py` does the same without OpenSSL by decoding the Base64 and searching the DER bytes for the flag pattern.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{read_mycert_d5121f1c}
```

## Flag

```text
academy{read_mycert_d5121f1c}
```

## Lessons Learned

- Certificates and CSRs are signed, not encrypted; every field is readable.
- Base64 inside PEM armour is only an encoding.
