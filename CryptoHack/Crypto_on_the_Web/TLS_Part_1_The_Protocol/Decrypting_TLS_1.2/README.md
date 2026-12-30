# Decrypting TLS 1.2 Writeup

## Summary

The challenge provides a TLS 1.2 packet capture and an RSA private key. The intended solve is to load the private key into Wireshark/tshark, decrypt the TLS stream, and read the HTTP response containing the flag.

## Triage

The folder contains:

```text
tls2_f84f9216f7bd77b7a1337889393296e1.cryptohack.org.pcapng
privkey_aa0c8200134016bdbbb9e521b6e5f3e4.pem
```

`strings` confirms the capture targets `tls2.cryptohack.org` and contains HTTP/1.1 negotiation metadata.

## Solve Path

In Wireshark, configure:

```text
Preferences -> Protocols -> TLS -> RSA keys list
```

Add the provided private key, then follow the decrypted TLS stream. With tshark, the equivalent workflow is to provide the RSA key through TLS preferences and export decrypted HTTP objects or stream data.

## Exploit

No standalone solve script is checked in for this challenge.

## Verification

`tshark` was not available in the local WSL image, so the decryption step was not reproduced during this archive pass. Local evidence confirms the necessary artifacts are present:

```text
tls2.cryptohack.org
http/1.1
privkey_aa0c8200134016bdbbb9e521b6e5f3e4.pem
```

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- TLS 1.2 RSA key exchange can be decrypted from a pcap if the server private key is available.
- This does not work for ephemeral Diffie-Hellman captures because the private key alone is insufficient.
