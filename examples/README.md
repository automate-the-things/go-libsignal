# go-libsignal Examples

> **Status: REFERENCE** · Last verified: 2026-12-23
> The programs under `examples/`: how to run each one and what it prints.

Runnable end-to-end examples demonstrating the Signal Protocol in Go.
Each example is a single self-contained `main.go` that uses freshly generated keys on every run.

## Prerequisites

- Go 1.27.4 or later, as `go.mod` requires.
- Run the commands from the repository root.

The commands set `GOWORK=off` so that Go does not use a `go.work` file from a
parent directory. This repository has no `go.work` file.

## Examples

### simple-session

Minimal Alice-to-Bob single-message exchange via X3DH (PQXDH) key agreement and Double Ratchet.
Bob generates a pre-key bundle, Alice processes it to establish the session and encrypts
"Hello, Bob!" as a `PreKeySignalMessage`. Bob decrypts it and prints the plaintext.

```
GOWORK=off go run ./examples/simple-session/
```

Expected output:
```
Alice -> Bob: Hello, Bob!
```

### sealed-sender

Alice sends a Sealed Sender V1 message to Bob. A trust-root key pair and server certificate
are generated in memory. Alice's `SenderCertificate` is signed by the server key. After
establishing a session via X3DH (PQXDH), Alice encrypts with `SealedSenderEncrypt` and Bob
decrypts with `SealedSenderDecryptWithKyber`, recovering both the plaintext and Alice's UUID.

```
GOWORK=off go run ./examples/sealed-sender/
```

Expected output:
```
Bob received from alice-00000000-0000-0000-0000-000000000001: Hello, Bob! This is sealed.
```

### group-messaging

Alice creates a SenderKey group, distributes a `SenderKeyDistributionMessage` to Bob and
Charlie, then encrypts "Hello, group!" with `GroupCipher.Encrypt`. Bob and Charlie each
independently decrypt the ciphertext via their own `GroupCipher.Decrypt` instances.

```
GOWORK=off go run ./examples/group-messaging/
```

Expected output:
```
Bob received from Alice: Hello, group!
Charlie received from Alice: Hello, group!
```
