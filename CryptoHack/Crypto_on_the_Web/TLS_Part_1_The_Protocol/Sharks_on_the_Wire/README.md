# Sharks on the Wire Writeup

## Summary

This challenge provides a packet capture and expects the HTTP/TLS traffic to be inspected. The local artifact shows an HTTP request and response inside the capture metadata, but no decrypted flag was available without packet tooling.

## Triage

The folder contains:

```text
cryptohack_6b3a90f7c585d399088758fda92fb9f6.org.pcapng
```

`strings` found:

```text
POST / HTTP/1.1
HTTP/1.1 200 OK
cryptohack.org
http/1.1
```

## Solve Path

Open the capture in Wireshark and follow the relevant TCP or TLS stream:

```bash
tshark -r cryptohack_6b3a90f7c585d399088758fda92fb9f6.org.pcapng -Y "http || tls"
```

If the stream is plaintext HTTP, follow the TCP stream directly. If it is TLS, use the available key material from the challenge, if supplied, to decrypt application data.

## Exploit

No standalone solve script is checked in for this challenge.

## Verification

`tshark` was not installed locally, so only a fallback metadata check was performed:

```text
POST / HTTP/1.1
HTTP/1.1 200 OK
```

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Start packet challenges by checking whether the payload is plaintext HTTP or encrypted TLS.
- `Follow TCP Stream` and `Follow TLS Stream` are the quickest paths to application-layer evidence.
