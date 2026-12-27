# KEM: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md). This page holds the types, sizes, checks and errors.

## Key types

| Constant | Value | Implementation |
|---|---|---|
| `KeyTypeKyber768` | `0x07` | None. `NewSecretKey`, `NewGuardedSecretKeyFromSecret`, `DeserializePublicKey` and `DeserializeCiphertext` return `ErrKeyTypeKyber768Unsupported` for this type |
| `KeyTypeKyber1024` | `0x08` | `Kyber1024KEM`, on the `kem/kyber/kyber1024` package of `cloudflare/circl` |
| `KeyTypeMLKEM768` | `0x09` | `MLKEM768KEM`, FIPS 203, on the standard library's `crypto/mlkem` |
| `KeyTypeMLKEM1024` | `0x0A` | `MLKEM1024KEM`, FIPS 203, on the standard library's `crypto/mlkem` |

## Sizes

| Algorithm | Public key | Secret key | Ciphertext | Shared secret |
|---|---|---|---|---|
| Kyber-1024 | 1568 bytes | 3168 bytes | 1568 bytes | 32 bytes |
| ML-KEM-768 | 1184 bytes | 64 bytes (seed) | 1088 bytes | 32 bytes |
| ML-KEM-1024 | 1568 bytes | 64 bytes (seed) | 1568 bytes | 32 bytes |

## Serialized form

`PublicKey.Serialize()` and `Ciphertext.Serialize()` put a type byte in front:

```
[type_byte] || raw_data
```

`SecretKey` has no serialized form with a type byte.

## Data types

| Type | Content | Checks |
|---|---|---|
| `PublicKey` | Key type and raw key | `DeserializePublicKey` checks type and length. `NewPublicKey` does not |
| `SecretKey` | Key type and raw key | `NewSecretKey` checks type and length |
| `Ciphertext` | Key type and raw data | `DeserializeCiphertext` checks type and length. `NewCiphertext` does not |
| `SharedSecret` | `[32]byte` | |
| `KeyPair` | `Public *PublicKey` and `Secret *SecretKey` | |

`Data()` on a public key, a secret key or a ciphertext returns a copy. The caller wipes a copy of a secret key. `SecretKey.Zeroize()` wipes the key.

`Encapsulate` and `Decapsulate` check that the key type matches the algorithm. They return `KeyTypeMismatchError` if it does not.

## Guarded types

### GuardedSecretKey

This type wraps a `secret.Secret`.

- **`NewGuardedSecretKey`** moves the data into locked memory and wipes the source slice. It does not check the key type or the length.
- **`NewGuardedSecretKeyFromSecret`** takes ownership of a `Secret` and checks the key type and the length. If a check fails, it destroys the secret.
- **`Data`** returns a heap copy that the caller must wipe. It panics if the key was destroyed.
- **`Clone`** makes an independent copy in new locked memory. **`CloneSecret`** returns the raw key as a new `Secret`.
- **`Destroy`** wipes and frees the memory. It can be called more than once.

`Decapsulate` implements `keyops.Decapsulator`. It takes a serialized ciphertext with its type byte, runs the guarded Kyber-1024 code and returns a `secret.Secret32`. `DecapsulateGuarded` does the same and returns a `GuardedSharedSecret`. Both support only `KeyTypeKyber1024`. For another key type they return `UnsupportedKeyTypeError`, if the ciphertext can be deserialized. If it cannot, they return `DeserializeError`.

### GuardedSharedSecret

This type wraps a `secret.Secret32`.

- **`NewGuardedSharedSecret`** takes the array by value. The caller wipes its own array.
- **`NewGuardedSharedSecretFromSlice`** requires exactly 32 bytes and then wipes the source slice. It does not wipe a slice of another length: the caller clears it.
- **`NewGuardedSharedSecretFromSecret32`** takes ownership of the `Secret32`.
- **`Bytes`** and **`Array`** return a copy that the caller must wipe. They panic if the secret was destroyed.
- **`Secret32`** returns the secret inside.
- **`Destroy`** can be called more than once.

### GuardedKyber1024

`GuardedKyber1024` has the same three operations as the `KEM` interface, but with guarded types. It does not implement `KEM`.

### GuardedKeyPair

This type holds a `*PublicKey` and a `*GuardedSecretKey`. `GuardedFromPublicAndPrivate` makes one from a serialized public key and a raw secret key. It checks the type and both lengths, and wipes the secret key slice on success and on error. `Destroy` wipes only the secret key, because a public key is not sensitive.

## Errors

| Error | Condition |
|---|---|
| `ErrNoKeyTypeIdentifier` | The input to deserialize is empty |
| `ErrEmptyInput` | The input holds a type byte but no data |
| `BadKEMKeyTypeError` | The type byte is not known. Matches `ErrInvalidKeyType` with `errors.Is` |
| `ErrKeyTypeKyber768Unsupported` | The key type is `KeyTypeKyber768`, which has no implementation |
| `KeyTypeMismatchError` | The type of a key or ciphertext does not match the algorithm |
| `BadKeyLengthError` | A key has the wrong length |
| `BadCiphertextLengthError` | A ciphertext has the wrong length |
| `UnsupportedKeyTypeError` | The operation does not support this key type |
| `KeyGenError` | Key generation failed |
| `MarshalError`, `UnmarshalError` | A key could not be serialized or deserialized |
| `EncapsulationError`, `DecapsulationError` | The operation failed |
| `GuardedKeyAllocationError` | A constructor, a clone or a guarded operation could not get locked memory, or it recovered from a panic. The constructors that take a slice also return it for nil, and `NewGuardedSharedSecretFromSlice` for a length other than 32 bytes |
| `GuardedKeyDestroyedError` | The guarded key was already destroyed |
| `DeserializeError` | A ciphertext could not be deserialized |

Every type implements `error`. The types that wrap a cause, such as `KeyGenError` and `MarshalError`, implement `Unwrap`, so `errors.Is` and `errors.As` see the cause.

## Tests

The tests are next to the code in `pkg/kem/*_test.go`.
