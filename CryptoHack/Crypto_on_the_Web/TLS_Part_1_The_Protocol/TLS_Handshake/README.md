# TLS Handshake Writeup

## Summary

The challenge provides a packet capture of a TLS connection. The intended solve is to inspect the handshake and extract the requested metadata from the ClientHello/ServerHello and certificate exchange.

## Triage

The folder contains:

```text
cryptohack_6b3a90f7c585d399088758fda92fb9f6.org.pcapng
```

`strings` confirms TLS and HTTP metadata are present, including `cryptohack.org`, `http/1.1`, `POST / HTTP/1.1`, and `HTTP/1.1 200 OK`.

## Solve Path

With Wireshark or tshark, filter handshake records:

```bash
tshark -r cryptohack_6b3a90f7c585d399088758fda92fb9f6.org.pcapng -Y "tls.handshake"
```

Then inspect the fields the challenge asks for, such as SNI, negotiated protocol, TLS version, cipher suite, certificate subject, or key-exchange extension.

## Exploit

No standalone solve script is checked in for this challenge.

## Verification

`tshark` was not available in the WSL image used for this archive pass. A fallback `strings` pass confirmed the capture contains the expected TLS/HTTP host evidence:

```text
cryptohack.org
http/1.1
POST / HTTP/1.1
HTTP/1.1 200 OK
```

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- TLS handshake metadata can be inspected without decrypting application data.
- Wireshark/tshark is the right tool for exact field extraction from pcapng files.
