# go-libsignal Examples

> **Status: REFERENCE** · Last verified: 2026-12-27
> The programs under `examples/`: how to run each one and what it prints.

Runnable end-to-end examples demonstrating the Signal Protocol in Go.
Each example is a single self-contained `main.go` that uses freshly generated keys on every run.

`simple-session` and `sealed-sender` keep their keys in small in-memory stores that
follow the [store contracts](../docs/state-and-stores/engineering.md#pre-keys). Every pre-key
is treated as one-time. When Bob's session setup consumes a pre-key, the store deletes the
record and releases its locked private key: `RemovePreKey` for the one-time EC pre-key,
`MarkKyberPreKeyUsed` for the Kyber pre-key. `LoadKyberPreKey` reports a missing or consumed
key with `store.ErrStoreNotFound`. These stores are for the examples only. A real application
keeps its keys in persistent, encrypted storage.

## Prerequisites

- Go 1.27.5 or later, as `go.mod` requires.
- Run the commands from the repository root.

The commands set `GOWORK=off` so that Go does not use a `go.work` file from a
parent directory. This repository has no `go.work` file.

The library's default logger writes `[DEBUG]` lines to standard output, so each
program prints some log lines before the output shown below.

## Examples

### simple-session

Minimal Alice-to-Bob single-message exchange via PQXDH key agreement and Double Ratchet.
Bob generates a pre-key bundle, Alice processes it to establish the session and encrypts
"Hello, Bob!" as a `PreKeySignalMessage`. Bob decrypts it with `DecryptPreKeyMessage`, which
consumes his pre-keys only after the message decrypts, and prints the plaintext.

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
establishing a session via PQXDH, Alice encrypts with `SealedSenderEncrypt` and Bob
decrypts with `SealedSenderDecryptWithKyber`, recovering both the plaintext and Alice's UUID.

```
GOWORK=off go run ./examples/sealed-sender/
```

Expected output:
```
Bob received from 00000000-0000-4000-8000-00000000000a: Hello, Bob! This is sealed.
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
