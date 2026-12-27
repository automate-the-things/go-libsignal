# Elliptic curves: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Problem

A Signal device has one Curve25519 identity key and uses it for two jobs. It agrees on shared secrets with X25519, and it signs other keys. Ordinary Ed25519 signatures need a different key form, so the library needs a signature scheme that works with a Curve25519 key. The private key must also stay in protected memory while it is used.

## Shape

`pkg/ecc` holds the keys and three operations:

| Operation | Result |
|---|---|
| X25519 key agreement | A 32-byte shared secret in locked memory |
| XEdDSA | A 64-byte signature made with a Curve25519 key |
| VXEdDSA | A 96-byte signature and a 32-byte output of a verifiable random function (VRF) |

`pkg/crypto/keyops` holds small interfaces for the same operations. A type that implements them can keep its private key in hardware and never show the bytes.

## One key for two jobs

XEdDSA converts between the Montgomery form of a key (Curve25519) and the Edwards form (Ed25519). The same key pair can then sign and agree. The scheme is described in the [first proposal](https://moderncrypto.org/mail-archive/curves/2014/000205.html) and in the [XEdDSA and VXEdDSA specification](https://signal.org/docs/specifications/xeddsa/).

A Montgomery public key does not say which of two Edwards points it stands for. The signer puts that one missing bit into the signature.

VXEdDSA adds a VRF. For one key and one message, the VRF output is always the same, and anyone with the public key can check it. No other package in this library calls VXEdDSA. It is exported for applications.

## Components

| Path | Responsibility |
|---|---|
| `pkg/ecc/curve.go` | Key generation, decoding, and the sign and verify functions |
| `pkg/ecc/djb_ec_public_key.go` | The public key and its canonical check |
| `pkg/ecc/guarded_private_key.go`, `pkg/ecc/guarded_key_pair.go` | The private key in locked memory |
| `pkg/ecc/djb_ec_private_key.go` | A plain private key for test vectors |
| `pkg/ecc/sign_curve25519.go` | XEdDSA |
| `pkg/ecc/vxeddsa.go` | VXEdDSA, Elligator 2 and hash-to-point |
| `pkg/kdf/hkdf.go` | `CalculateSharedSecret`, X25519 on plain arrays |
| `pkg/crypto/keyops` | Interfaces for signers, key agreement, KEM and RSA keys |
| `pkg/crypto/elligator` | The inverse Elligator map for ristretto, used by `pkg/zkgroup` |

## Data flow

```
GenerateKeyPair -> private key in locked memory
                     |-- Agreement(peer key) -> shared secret in locked memory
                     |-- Sign(message)       -> 64-byte signature
                     '-- VRFSign(message)    -> 96-byte signature, 32-byte output
```

## Trust boundaries

- **Public keys and signatures from a peer are untrusted.** Verification rejects a public key that is not a canonical field element and a scalar that is out of range. [Engineering](engineering.md) gives the exact checks for XEdDSA and VXEdDSA.
- **A peer key can be of low order.** Key agreement rejects a key that gives an all-zero secret.
- **`GuardedECPrivateKey` stores the private key in locked memory.** See [protected memory](../protected-memory/architecture.md).
- **An external signer is trusted.** The library cannot check how it stores the key.

## What it does not do

- It does not implement plain Ed25519 for callers.
- It does not check that the two halves passed to `KeyPairFromBytes` belong together.
- It does not contain a driver for any hardware key store. An application supplies one behind the `keyops` interfaces.
