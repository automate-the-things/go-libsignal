# Architecture Overview

> **Status: REFERENCE** · Last verified: 2026-12-23
> As-built description of go-libsignal code owned by this repository.

go-libsignal is a Go port of Signal's Rust `libsignal` reference implementation. It covers PQXDH key exchange, Double Ratchet messaging, SenderKey group messaging, Sealed Sender anonymity, post-quantum ratcheting (SPQR/ML-KEM Braid), zero-knowledge credentials, and secure value recovery.

## Layered Architecture

The codebase is organized into five layers. Packages import packages from their own layer or from layers below it. The exception is `serialize` in layer 1, which imports the layer 2 record types it serializes.

Package paths on this page are relative to `pkg/`.

### Layer 0: Cryptographic Primitives

Low-level cryptographic operations and memory protection.

| Package | Purpose |
|---------|---------|
| `util/crypto/secret` | Secret storage in locked memory (mlock, guard pages) |
| `util/crypto` | Zeroization of byte slices and arrays |
| `cipher` | AES-256-GCM-SIV (RFC 8452), AES-256-GCM, AES-256-CBC, AES-256-CTR, HPKE |
| `ecc` | Curve25519 key pairs, XEdDSA/VXEdDSA signing |
| `kem` | Round-3 Kyber-1024 via cloudflare/circl; ML-KEM-768 and ML-KEM-1024 via the standard library |
| `kdf` | HKDF (RFC 5869) key derivation, X25519 key agreement |
| `crypto/keyops` | Abstract interfaces for signing, key agreement, KEM and RSA signing |
| `crypto/elligator` | Elligator inverse map (constant-time) |
| `poksho` | Zero-knowledge proofs, Stateful Hash Object |

### Layer 1: Protocol Types and Keys

Message formats, identity types, and key derivation structures.

| Package | Purpose |
|---------|---------|
| `protocol` | ServiceId (ACI/PNI), SignalMessage, PreKeySignalMessage, SenderKeyMessage, SenderKeyDistributionMessage |
| `keys/root` | Root key with ratchet step (HKDF derive) |
| `keys/chain` | Chain key with forward ratchet (HMAC chain) |
| `keys/message` | Per-message encryption keys |
| `keys/identity` | Identity public keys and key pairs |
| `keys/prekey` | PreKeyBundle aggregation |
| `keys/session` | Derived secrets from PQXDH |
| `serialize` | JSON and Protobuf serialization |
| `proto/*pb` | Generated protobuf types (`fingerprintpb`, `pqratchetpb`, `sealedpb`, `servicepb`, `storagepb`, `wirepb`) |

### Layer 2: Ratcheting and Session Management

Session state machines, ratchet protocols, and persistent storage.

| Package | Purpose |
|---------|---------|
| `ratchet` | PQXDH key agreement, Double Ratchet initialization |
| `session` | Session cipher (encrypt/decrypt), session builder |
| `state/record` | Session, PreKey, SignedPreKey, KyberPreKey records |
| `state/store` | Store interfaces (Session, PreKey, IdentityKey, etc.) |
| `groups` | SenderKey group cipher and session builder |
| `groups/ratchet` | SenderKey chain key / message key derivation |
| `groups/state/record` | `SenderKey` and `SenderKeyState` records |
| `groups/state/store` | `SenderKey` store interface |
| `spqr` | Sparse Post-Quantum Ratchet (PQ key chains; a new epoch needs an ML-KEM Braid, which `session` does not attach) |
| `mlkembraid` | ML-KEM Braid SCKA (11-state machine for PQ key agreement) |
| `tripleratchet` | Standalone Triple Ratchet (EC + PQ hybrid, snapshot/restore rollback); `session` uses `spqr` directly instead |

The optional X3DH functions in `ratchet` are compiled only with the `legacy_x3dh` build tag, and `session` does not call them.

### Layer 3: Application Protocols

Higher-level protocols built on the session layer.

| Package | Purpose |
|---------|---------|
| `sealed` | Sealed Sender v1 (ECDH, HKDF, AES-CTR with HMAC) and multi-recipient v2 (ECDH, HKDF, AES-256-GCM-SIV) |
| `fingerprint` | Safety number fingerprints for identity verification |
| `backup` | Message backup key derivation, frame encryption, backup reading and validation |
| `svr` | Secure Value Recovery v4 (OPRF, secret shares split across all servers) |
| `accountkeys` | Argon2 PIN hashing, account entropy pool, backup and SVR key derivation |
| `devicetransfer` | RSA key generation, X.509 self-signed certificates |
| `incrementalmac` | Incremental HMAC (SHA-256 by default, SHA-512 optional) with a MAC per chunk for large payloads |
| `media` | MP4 and WebP structure validation; `media/goextensions` handles JPEG, PNG and GIF |
| `sesame` | Sesame multi-device session management |

### Layer 4: Identity and Credentials

Zero-knowledge credential systems and identity management.

| Package | Purpose |
|---------|---------|
| `zkcredential` | Anonymous credentials (Chase-Perrin-Zaverucha scheme) |
| `zkgroup` | ZK groups, auth credentials, profile credentials, receipts |
| `usernames` | Username generation, hashing, encrypted username links |
| `keytrans` | Key transparency: VRF proofs, Merkle tree verification |
| `attest` | SGX/DCAP remote attestation, Noise NK handshake |
| `net` | Network layer interfaces and types (CDSI, SVR, chat, WebSocket); callers supply the transport |

### Supporting Packages

| Package | Purpose |
|---------|---------|
| `sessionmanagement` | Message-level encrypt and decrypt functions over `session` |
| `logger` | Logging |
| `util/keyhelper` | Key and registration ID generation |
| `util/bytehelper`, `util/errorhelper`, `util/medium`, `util/optional` | Small shared helpers |

## Package Dependency Graph

In the chains below, an arrow points from a package to one it depends on:

```
session.Cipher
  -> state/record.Session (session state)
  -> spqr (post-quantum ratchet)
  -> ratchet (PQXDH + Double Ratchet init)
     -> kem (Kyber)
        -> util/crypto/secret (go-enclave)
     -> keys/root, keys/chain, keys/message (key derivation)
        -> kdf (HKDF)
        -> ecc (Curve25519)

sealed.SealedSenderEncrypt
  -> session.Cipher (inner encryption)
  -> ecc (ephemeral key pairs)
  -> kdf (X25519 agreement, HKDF)
  -> cipher (AES-CTR)

spqr.SPQR
  -> mlkembraid.Braid (PQ key agreement)
  -> kdf (HKDF)
  -> util/crypto/secret (epoch chain keys)
```

## Session Lifecycle

A typical 1:1 messaging session follows this flow:

1. **Key bundle fetch**: The sender fetches the recipient's PreKeyBundle (identity key, signed pre-key, Kyber pre-key, and optionally a one-time pre-key).

2. **Session setup** (`session.Builder.ProcessBundle`): Runs PQXDH key agreement via `ratchet.CalculateSenderSession`, derives root key + chain keys + initial PQ ratchet key, stores the new session in `state/store.Session`.

3. **First message** (`session.Cipher.Encrypt`): Produces a `PreKeySignalMessage` containing the sender's base key, identity key, and Kyber ciphertext. It also carries the registration ID and pre-key IDs. The sender keeps producing this message type until the recipient's first reply. The recipient's `session.Cipher` passes it to `session.Builder.Process`, which runs `ratchet.CalculateReceiverSession` to establish their side.

4. **Subsequent messages** (`session.Cipher.Encrypt/Decrypt`): The Double Ratchet advances chain keys on each message. When a message arrives with a new ratchet key, the receiver performs a DH ratchet step: it generates a new EC key pair and derives new root and chain keys.

5. **PQ ratcheting**: SPQR derives one key for each message, and the session mixes it into the message keys. The session starts SPQR with `spqr.InitialState`, which attaches no ML-KEM Braid. SPQR therefore stays in its first epoch and adds no new post-quantum secret after setup. With a Braid, which `session` does not attach, SPQR carries Braid chunks on each message and advances to a new epoch when a Braid round completes. See [with and without a Braid](../spqr/architecture.md#with-and-without-a-braid).

## Store Interface Pattern

The library defines storage as Go interfaces in `state/store`, and in `groups/state/store` for sender keys. Callers provide their own implementations (SQLite, in-memory, etc.). The core store interfaces, all in `state/store` except `SenderKey`, are:

- `store.Session` -- load, store, and query session records
- `store.PreKey` -- one-time pre-key storage
- `store.SignedPreKey` -- signed pre-key storage
- `store.KyberPreKey` -- Kyber pre-key storage (for PQXDH)
- `store.IdentityKey` -- identity key pair and trusted identity storage
- `store.SenderKey` (in `groups/state/store`) -- SenderKey records for group messaging
- `store.SignalProtocol` -- composite interface combining the six stores above

Sessions are loaded, mutated in memory, then stored back. The store implementation handles persistence. `session` does not lock around the load, mutate and store steps, so the caller must serialize operations on the same session. `sesame.Manager` holds its own lock.

## Serialization

Two serialization backends are provided:

- `serialize.NewJSONSerializer()` -- human-readable
- `serialize.NewProtobufSerializer()` -- compact binary, in the wire and storage formats of the Rust reference

Both return a `*serialize.Serializer`, a struct that bundles all serializers together and is passed to session builders and ciphers. Its members implement the serializer interfaces that the record and message packages define, such as `SessionSerializer` and `StateSerializer` in `state/record` and `SignalMessageSerializer` in `protocol`.

## Constants

Key protocol constants. Names that start with a lower-case letter are internal to their package:

| Constant | Value | Location |
|----------|-------|----------|
| `CurrentVersion` | 4 | `protocol` |
| `maxMessageKeys` | 2000 | `state/record`, `groups/state/record` |
| `maxReceiverChains` | 5 | `state/record` |
| `archivedStatesMaxLength` | 40 | `state/record` |
| `maxFutureMessages` | 25000 | `session` |
| `maxSenderKeyStates` | 5 | `groups/state/record` |
| `macLength` | 8 | `protocol` |
| `DerivedSecretsSize` | 96 | `keys/root` (RootKey + ChainKey + InitialPQRKey) |

## External Dependencies

| Dependency | Used For |
|------------|----------|
| `filippo.io/edwards25519` | Edwards25519 point and field arithmetic |
| `github.com/jeremyhahn/go-enclave` | mlock'd memory, guard pages, canary; zeroizes on destruction |
| `github.com/cloudflare/circl` | Round-3 Kyber-1024 KEM (not FIPS 203 ML-KEM, which uses the standard library) |
| `github.com/flynn/noise` | Noise NK handshake for attestation channels |
| `github.com/gtank/ristretto255` | Ristretto255 group for ZK credentials, usernames and SVR |
| `golang.org/x/crypto` | Argon2, HKDF, Curve25519, ChaCha20-Poly1305 |
| `google.golang.org/protobuf` | Protocol buffer serialization |
| `github.com/Eyevinn/mp4ff` | MP4 parsing in `media` |
| `golang.org/x/text` | Unicode normalization of PINs in `accountkeys` |
| `pgregory.net/rapid` | Property-based tests |
