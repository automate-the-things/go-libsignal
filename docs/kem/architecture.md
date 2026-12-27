# KEM: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A quantum computer could break X25519. An attacker can record traffic now and decrypt it later. The Signal protocol therefore mixes in a second secret from a lattice-based key encapsulation mechanism (KEM).

## Shape

`pkg/kem` gives one interface for three algorithms:

| Algorithm | Standard | Use in this library |
|---|---|---|
| Kyber-1024 | Round 3 of the NIST competition | PQXDH, the post-quantum form of the X3DH key agreement |
| ML-KEM-768 | FIPS 203 | The `MLKEM768IncrementalKEM` type of the [ML-KEM Braid](../mlkem-braid/architecture.md) |
| ML-KEM-1024 | FIPS 203 | Exported for applications |

The sender encapsulates to a public key and gets a shared secret and a ciphertext. The recipient decapsulates the ciphertext and gets the same shared secret:

```
Sender                              Recipient
------                              ---------
                                    kp, _ := k.Generate()
                                    // send kp.Public to sender

ss, ct, _ := k.Encapsulate(pk)
// send ct to recipient
                                    ss, _ := k.Decapsulate(kp.Secret, ct)
// ss is now shared                 // ss is now shared
```

In the diagram, `k` is a `KEM` implementation, such as the result of `NewKyber1024KEM()`.

## Similar names, different algorithms

Round-3 Kyber and ML-KEM are not interoperable, even where the sizes match. Kyber-1024 and ML-KEM-1024 have public keys and ciphertexts of the same length. Each algorithm therefore has its own type byte, and every operation checks it.

## Guarded types

For production use, keep secret keys and shared secrets in locked memory. The guarded types do this for Kyber-1024. They follow the rules in [protected memory](../protected-memory/architecture.md).

## Components

| Path | Responsibility |
|---|---|
| `pkg/kem/kem.go` | The `KEM` interface, key types, keys and ciphertexts |
| `pkg/kem/kyber.go` | Kyber-1024, on `cloudflare/circl` |
| `pkg/kem/mlkem768.go`, `pkg/kem/mlkem1024.go` | ML-KEM, on the standard library's `crypto/mlkem` |
| `pkg/kem/guarded_kem.go`, `pkg/kem/guarded_secret.go` | Guarded keys, secrets and operations |
| `pkg/kem/errors.go` | The error types of the operations |

## Trust boundaries

- **Keys and ciphertexts from a peer are untrusted.** Use `DeserializePublicKey` and `DeserializeCiphertext` for them. They check the type and the length. `NewPublicKey` and `NewCiphertext` do not.
- **The type must match.** `Encapsulate` and `Decapsulate` reject a key or a ciphertext of another algorithm.

## What it does not do

- It does not implement round-3 Kyber-768. The type byte exists, but no operation supports it.
- It has no guarded operations for ML-KEM-768 or ML-KEM-1024.
- It does not authenticate the peer. The protocol above it does.
