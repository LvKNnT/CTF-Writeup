# Saying Hello Writeup

## Summary

This TLS starter is about recognizing the purpose of the ClientHello and ServerHello messages. The local challenge folder does not contain a solve script or saved output, so this writeup records the protocol-level solution path rather than a captured flag.

## Triage

No local artifacts were present in `Saying_Hello`. The neighboring TLS folders contain packet captures and TLS helper scripts, but this starter appears to be an answer-only conceptual task.

## Solve Path

In TLS, the handshake begins with a ClientHello advertising protocol versions, cipher suites, extensions, and randomness. The server replies with a ServerHello selecting the negotiated parameters.

For a packet capture, the workflow would be:

```bash
tshark -r capture.pcapng -Y "tls.handshake.type == 1 || tls.handshake.type == 2"
```

Then inspect the handshake fields requested by the challenge prompt.

## Exploit

No standalone solve script is checked in for this challenge.

## Verification

```text
No local flag or solve output was present in the checked-in artifacts.
```

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- ClientHello and ServerHello define the negotiated TLS parameters.
- TLS challenge starters often only require reading handshake metadata, not decrypting application data.
