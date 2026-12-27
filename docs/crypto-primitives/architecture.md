# Crypto primitives: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

The Signal protocol uses a fixed set of symmetric algorithms, one hybrid public-key scheme and one key derivation function. Each must give the same bytes as the Rust reference library. The protocol packages need one place that implements them, checks key and nonce sizes and returns typed errors.

## Shape

Three packages hold the primitives. They know nothing about sessions, messages or storage. A caller passes keys and data and gets bytes back.

| Primitive | Package | Used in this library by |
|---|---|---|
| AES-256-CBC with PKCS#7 padding | `pkg/cipher` | Session cipher, group cipher, triple ratchet, backup export |
| AES-256-CTR with a 32-bit counter | `pkg/cipher` | [Sealed sender](../sealed-sender/architecture.md) v1 |
| AES-256-GCM | `pkg/cipher` | Exported for applications |
| AES-256-GCM-SIV | `pkg/cipher` | Sealed sender v2, [SVR](../svr/architecture.md), zero-knowledge groups |
| HPKE, Base mode | `pkg/cipher` | Exported for applications |
| HKDF-SHA256 | `pkg/kdf` | Ratchets, root keys, sender keys, sealed sender, [SPQR](../spqr/architecture.md), [ML-KEM Braid](../mlkem-braid/architecture.md) |
| Incremental MAC | `pkg/incrementalmac` | Exported for applications |

## Choice of algorithms

- **AES-GCM-SIV where a nonce can repeat.** Sealed sender v2 and SVR use AES-GCM-SIV, not AES-GCM. If a nonce repeats under one key, AES-GCM-SIV shows only whether the same plaintext was encrypted twice. The plaintext stays confidential.
- **A 32-bit counter for AES-CTR.** The Rust library uses `ctr::Ctr32BE<Aes256>`. The Go standard library's `cipher.NewCTR` counts over the full 128 bits. The two agree until the 32-bit counter wraps. This package rejects input that would pass that point, so the difference cannot appear and no key stream repeats within one call or one `AES256CTR` stream.
- **HPKE from the standard library.** `pkg/cipher/hpke.go` uses `crypto/hpke`. This package adds the Signal wire format and typed errors, and wipes its own copies of a private key.
- **Many MACs over one stream.** A single MAC over a large file can be checked only after the last byte. The incremental MAC gives one MAC for each chunk boundary, so a receiver can stop at the first bad chunk.

## Components

| Path | Responsibility |
|---|---|
| `pkg/cipher/Cipher.go`, `pkg/cipher/aescbc.go` | AES-256-CBC and PKCS#7 padding |
| `pkg/cipher/aesctr.go` | AES-256-CTR, one-shot and streaming |
| `pkg/cipher/aesgcm.go` | AES-256-GCM, one-shot and in parts |
| `pkg/cipher/aesgcmsiv.go` | AES-256-GCM-SIV (RFC 8452) |
| `pkg/cipher/polyval.go` | POLYVAL, the hash inside AES-GCM-SIV |
| `pkg/cipher/hpke.go` | HPKE (RFC 9180) and the Signal type byte |
| `pkg/kdf/HKDF.go` | HKDF-SHA256, X25519 shared secret, `KeyMaterial` |
| `pkg/incrementalmac/incrementalmac.go` | Chunked HMAC, computation and validation |
| `errors.go` in each of the three packages | The error types |

`kdf.CalculateSharedSecret` is an elliptic-curve operation that lives in `pkg/kdf`. It is described in [elliptic curves](../elliptic-curves/engineering.md#x25519-agreement).

## Data flow

A typical message key follows this path:

```
shared secret -> HKDF-SHA256 -> cipher key | MAC key | IV -> AES-256-CBC
```

HKDF turns one secret into as many bytes as the caller needs. The `info` string separates one use from another.

## Trust boundaries

- **Ciphertext from the network is untrusted.** A decrypt function returns an error for an input whose length is not possible. It does not read past the end of the input.
- **AES-CBC and AES-CTR do not authenticate.** The caller must check a MAC first. A caller that answers a network peer must turn every AES-CBC decrypt error into one opaque failure.
- **AEAD functions authenticate.** They return no plaintext if the tag is wrong.
- **The caller owns the keys.** Functions that take a key as a slice do not wipe the caller's slice. See [protected memory](../protected-memory/architecture.md) for how to hold a key.

## What it does not do

- It does not choose or generate nonces and IVs for AES-CBC, AES-GCM, AES-GCM-SIV and `AES256CTR`. The caller supplies them. The one-shot AES-CTR functions use a fixed zero nonce, and HPKE derives its own nonces.
- It does not write keys to storage.
- It does not implement HPKE modes other than Base, or a second HPKE cipher suite.
- It does not use hardware instructions for POLYVAL. The pure Go code is correct but is not tuned for throughput.
