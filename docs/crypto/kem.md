# Post-Quantum Key Encapsulation Mechanisms

> **Status: REFERENCE** · Last verified: 2026-12-23
> As-built description of go-libsignal code owned by this repository.

Package `kem` provides lattice-based Key Encapsulation Mechanisms (KEMs) for post-quantum key exchange in the Signal Protocol. The package supports round-3 Kyber-1024 and the FIPS 203 algorithms ML-KEM-768 and ML-KEM-1024. Kyber-1024 also has guarded operations, which keep secrets in locked memory. Source files are in `pkg/kem/`.

## Algorithm Variants

### Kyber-1024

**File:** `kyber.go`

Used for PQXDH key exchange (the post-quantum extension of X3DH). Backed by `cloudflare/circl`'s `kem/kyber/kyber1024` package.

Type identifier: `KeyTypeKyber1024 = 0x08`

### ML-KEM-768

**File:** `mlkem768.go`

`MLKEM768KEM` implements FIPS 203 ML-KEM-768 with the Go standard library's `crypto/mlkem`. It is not round-3 Kyber-768, and the two are not interoperable.

Type identifier: `KeyTypeMLKEM768 = 0x09`

The package also defines `KeyTypeKyber768 = 0x07` for round-3 Kyber-768, but has no implementation of it. Creating or deserializing a key of that type returns `ErrKeyTypeKyber768Unsupported`.

### ML-KEM-1024

**File:** `mlkem1024.go`

`MLKEM1024KEM` implements FIPS 203 ML-KEM-1024 with the Go standard library's `crypto/mlkem`.

Type identifier: `KeyTypeMLKEM1024 = 0x0A`

Its public key and ciphertext have the same sizes as those of Kyber-1024, but the algorithms are not interoperable.

## Key Sizes

| Algorithm | Public Key | Secret Key | Ciphertext | Shared Secret |
|-----------|-----------|------------|------------|---------------|
| Kyber-1024 | 1568 bytes | 3168 bytes | 1568 bytes | 32 bytes |
| ML-KEM-768 | 1184 bytes | 64 bytes (seed) | 1088 bytes | 32 bytes |
| ML-KEM-1024 | 1568 bytes | 64 bytes (seed) | 1568 bytes | 32 bytes |

`PublicKey.Serialize()` and `Ciphertext.Serialize()` add a 1-byte type prefix: `[type_byte] || raw_data`. `SecretKey` has no serialized form with a prefix.

## Core Types

### KEM Interface

```go
type KEM interface {
    KeyType() KeyType
    Generate() (*KeyPair, error)
    Encapsulate(publicKey *PublicKey) (*SharedSecret, *Ciphertext, error)
    Decapsulate(secretKey *SecretKey, ciphertext *Ciphertext) (*SharedSecret, error)
}
```

Implementations: `Kyber1024KEM`, `MLKEM768KEM` and `MLKEM1024KEM`, created with `NewKyber1024KEM()`, `NewMLKEM768KEM()` and `NewMLKEM1024KEM()`.

### Data Types

**`PublicKey`** -- holds key type and raw key data. Created via `NewPublicKey(keyType, data)` or `DeserializePublicKey(serialized)`. Only `DeserializePublicKey` validates the type and length. `Data()` returns a defensive copy.

**`SecretKey`** -- holds key type and raw key data. Created via `NewSecretKey(keyType, data)` with length validation for the key type. `Data()` returns a defensive copy, and `Zeroize()` wipes the key.

**`Ciphertext`** -- holds key type and raw encapsulated data. Created via `NewCiphertext(keyType, data)` or `DeserializeCiphertext(serialized)`. Only `DeserializeCiphertext` validates the type and length.

**`SharedSecret`** -- `[32]byte` typedef. The output of encapsulation and decapsulation.

**`KeyPair`** -- holds `Public *PublicKey` and `Secret *SecretKey`.

## Encapsulation Flow

In this diagram, `k` is a `KEM` implementation, such as the result of `NewKyber1024KEM()`.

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

Both `Encapsulate` and `Decapsulate` validate that the key types match the expected algorithm (`KeyTypeMismatchError` on mismatch).

---

## Guarded KEM Types

**Files:** `guarded_kem.go`, `guarded_secret.go`

For production use, secret keys and shared secrets should be stored in locked memory.

### GuardedSecretKey

Wraps a `secret.Secret` (variable-length mlock'd buffer). Created via:

- `NewGuardedSecretKey(keyType KeyType, data []byte) (*GuardedSecretKey, error)` -- moves data into guarded memory, source slice is zeroized. It does not check the key type or length
- `NewGuardedSecretKeyFromSecret(keyType KeyType, s *secret.Secret) (*GuardedSecretKey, error)` -- takes ownership of an existing `Secret`, checks the key type and length, and destroys the secret if a check fails

Methods:
- `Type() KeyType`
- `Data() []byte` -- returns a heap copy made inside the enclave borrow; the caller zeroizes it (panics if destroyed)
- `Destroy()` -- zeroizes and frees guarded memory (idempotent)
- `IsDestroyed() bool`
- `Clone() (*GuardedSecretKey, error)` -- deep copy into new guarded memory
- `CloneSecret() (*secret.Secret, error)` -- copy of the raw key as a new `Secret`
- `Decapsulate(ciphertext []byte) (*secret.Secret32, error)` -- implements `keyops.Decapsulator`
- `DecapsulateGuarded(ciphertext []byte) (*GuardedSharedSecret, error)` -- returns richer type

The `Decapsulate` method on `GuardedSecretKey` deserializes the ciphertext (extracting the type byte), decapsulates it with the guarded Kyber-1024 implementation, and returns the shared secret. It accepts raw serialized ciphertext bytes (with type prefix). `Decapsulate` and `DecapsulateGuarded` support only `KeyTypeKyber1024`; for any other key type they return `UnsupportedKeyTypeError`.

### GuardedSharedSecret

Wraps a `secret.Secret32` (32-byte mlock'd buffer). Created via:

- `NewGuardedSharedSecret(data [32]byte) (*GuardedSharedSecret, error)` -- takes data by value; the caller zeroizes its own array
- `NewGuardedSharedSecretFromSlice(data []byte) (*GuardedSharedSecret, error)` -- must be exactly 32 bytes, source is zeroized
- `NewGuardedSharedSecretFromSecret32(s *secret.Secret32) *GuardedSharedSecret` -- takes ownership

Methods:
- `Bytes() []byte` -- heap copy made inside the enclave borrow; the caller zeroizes it (panics if destroyed)
- `Array() [32]byte` -- copy as a fixed array; the caller zeroizes it (panics if destroyed)
- `Destroy()` -- idempotent
- `IsDestroyed() bool`
- `Secret32() *secret.Secret32` -- access underlying Secret32

### Guarded KEM Operations

`GuardedKyber1024`, created with `NewGuardedKyber1024()`, offers the same three operations as the `KEM` interface but with guarded types. It does not implement `KEM`, and there are no guarded operations for ML-KEM-768 or ML-KEM-1024.

```go
type GuardedKyber1024 struct{}

func (g *GuardedKyber1024) Generate() (*GuardedKeyPair, error)
func (g *GuardedKyber1024) Encapsulate(publicKey *PublicKey) (*GuardedSharedSecret, *Ciphertext, error)
func (g *GuardedKyber1024) Decapsulate(secretKey *GuardedSecretKey, ciphertext *Ciphertext) (*GuardedSharedSecret, error)
```

Constructors that allocate locked memory return a `GuardedKeyAllocationError` when the allocation fails.

### GuardedKeyPair

Holds a `*PublicKey` and `*GuardedSecretKey`. The `Destroy()` method zeroizes only the secret key (public keys are not sensitive).

---

## Error Types

| Error | Condition |
|-------|-----------|
| `ErrNoKeyTypeIdentifier` | Input to deserialize is empty |
| `ErrEmptyInput` | Input holds a type byte but no data |
| `BadKEMKeyTypeError` | Unrecognized key type byte; matches `ErrInvalidKeyType` with `errors.Is` |
| `ErrKeyTypeKyber768Unsupported` | Key type is `KeyTypeKyber768`, which has no implementation |
| `KeyTypeMismatchError` | Key or ciphertext type does not match the algorithm |
| `BadKeyLengthError` | Key has the wrong length |
| `BadCiphertextLengthError` | Ciphertext has the wrong length |
| `UnsupportedKeyTypeError` | Operation not supported for key type |
| `KeyGenError` | Key generation failure |
| `MarshalError` | Key serialization failure |
| `UnmarshalError` | Key deserialization failure |
| `EncapsulationError` | Encapsulation failure |
| `DecapsulationError` | Decapsulation failure |
| `GuardedKeyAllocationError` | Locked-memory allocation failure |
| `GuardedKeyDestroyedError` | Operation on destroyed guarded key |
| `DeserializeError` | Ciphertext deserialization failure |

All error types implement `error`. Wrapping errors (`KeyGenError`, `MarshalError`, etc.) implement `Unwrap() error` for `errors.Is`/`errors.As` chains.
