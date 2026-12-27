# KEM: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/kem`. The behavior is in [engineering.md](engineering.md).

## Key types

```go
type KeyType byte

const (
    KeyTypeKyber768  KeyType = 0x07 // recognized, not supported
    KeyTypeKyber1024 KeyType = 0x08
    KeyTypeMLKEM768  KeyType = 0x09
    KeyTypeMLKEM1024 KeyType = 0x0A
)
```

## KEM interface

The caller owns the returned `SharedSecret` and must erase it after use.

```go
type SharedSecret [32]byte

type KEM interface {
    KeyType() KeyType
    Generate() (*KeyPair, error)
    Encapsulate(publicKey *PublicKey) (*SharedSecret, *Ciphertext, error)
    Decapsulate(secretKey *SecretKey, ciphertext *Ciphertext) (*SharedSecret, error)
}

func NewKyber1024KEM() *Kyber1024KEM
func NewMLKEM768KEM() *MLKEM768KEM
func NewMLKEM1024KEM() *MLKEM1024KEM
```

## Keys

Use `DeserializePublicKey` for a key from a peer. `NewPublicKey` does not check the type or the length.
`SecretKey.Data` returns a copy. The caller must erase it.

```go
type KeyPair struct {
    Public *PublicKey
    Secret *SecretKey
}

func NewPublicKey(keyType KeyType, data []byte) *PublicKey
func DeserializePublicKey(serialized []byte) (*PublicKey, error)
func (k *PublicKey) Type() KeyType
func (k *PublicKey) Serialize() []byte
func (k *PublicKey) Data() []byte

func NewSecretKey(keyType KeyType, data []byte) (*SecretKey, error)
func (k *SecretKey) Type() KeyType
func (k *SecretKey) Data() []byte
func (k *SecretKey) Zeroize()

func FromPublicAndPrivate(publicSerialized []byte, secretData []byte) (*KeyPair, error)
```

## Ciphertext

Use `DeserializeCiphertext` for a ciphertext from a peer. `NewCiphertext` does not check the type or the length.

```go
func NewCiphertext(keyType KeyType, data []byte) *Ciphertext
func DeserializeCiphertext(serialized []byte) (*Ciphertext, error)
func (c *Ciphertext) Type() KeyType
func (c *Ciphertext) Serialize() []byte
func (c *Ciphertext) Data() []byte
```

## Guarded secret key

`Data` returns a copy, and the caller must erase it. It panics after `Destroy`. The caller must destroy each
returned `Secret`, `Secret32` and guarded value.

```go
func NewGuardedSecretKey(keyType KeyType, data []byte) (*GuardedSecretKey, error)
func NewGuardedSecretKeyFromSecret(keyType KeyType, s *secret.Secret) (*GuardedSecretKey, error)
func (k *GuardedSecretKey) Type() KeyType
func (k *GuardedSecretKey) Data() []byte
func (k *GuardedSecretKey) Decapsulate(ciphertext []byte) (*secret.Secret32, error)
func (k *GuardedSecretKey) DecapsulateGuarded(ciphertext []byte) (*GuardedSharedSecret, error)
func (k *GuardedSecretKey) Clone() (*GuardedSecretKey, error)
func (k *GuardedSecretKey) CloneSecret() (*secret.Secret, error)
func (k *GuardedSecretKey) Destroy()
func (k *GuardedSecretKey) IsDestroyed() bool
```

## Guarded key pair

`GuardedFromPublicAndPrivate` checks the key type and both lengths, and erases `secretData`, also when it returns an error.

```go
type GuardedKeyPair struct {
    Public *PublicKey
    Secret *GuardedSecretKey
}

func GuardedFromPublicAndPrivate(publicSerialized []byte, secretData []byte) (*GuardedKeyPair, error)
func (k *GuardedKeyPair) Destroy()
```

## Guarded shared secret

`Bytes` and `Array` return a copy, and the caller must erase it. They panic after `Destroy`. `Secret32` returns the
inner value, not a copy: destroy only one of the two.

```go
func NewGuardedSharedSecret(data [32]byte) (*GuardedSharedSecret, error)
func NewGuardedSharedSecretFromSlice(data []byte) (*GuardedSharedSecret, error)
func NewGuardedSharedSecretFromSecret32(s *secret.Secret32) *GuardedSharedSecret
func (s *GuardedSharedSecret) Bytes() []byte
func (s *GuardedSharedSecret) Array() [32]byte
func (s *GuardedSharedSecret) Secret32() *secret.Secret32
func (s *GuardedSharedSecret) Destroy()
func (s *GuardedSharedSecret) IsDestroyed() bool
```

## Guarded Kyber-1024

```go
type GuardedKyber1024 struct{}

func NewGuardedKyber1024() *GuardedKyber1024
func (g *GuardedKyber1024) Generate() (*GuardedKeyPair, error)
func (g *GuardedKyber1024) Encapsulate(publicKey *PublicKey) (*GuardedSharedSecret, *Ciphertext, error)
func (g *GuardedKyber1024) Decapsulate(secretKey *GuardedSecretKey, ciphertext *Ciphertext) (*GuardedSharedSecret, error)
```

## Errors

Match a sentinel with `errors.Is`, and an error type with `errors.As`.

```go
var (
    ErrNoKeyTypeIdentifier        error // empty input
    ErrEmptyInput                 error // a type byte and no data
    ErrKeyTypeKyber768Unsupported error // type 0x07
    ErrInvalidKeyType             error // matches each BadKEMKeyTypeError
)
```

| Type | Meaning |
|---|---|
| `BadKEMKeyTypeError` | Unknown type byte |
| `BadKeyLengthError` | Wrong key length for the type |
| `BadCiphertextLengthError` | Wrong ciphertext length for the type |
| `KeyTypeMismatchError` | The key or the ciphertext is of another algorithm |
| `UnsupportedKeyTypeError` | `GuardedSecretKey` cannot decapsulate for this key type |
| `DeserializeError` | `GuardedSecretKey` cannot parse the ciphertext |
| `KeyGenError`, `MarshalError`, `UnmarshalError` | The algorithm cannot make or parse a key |
| `EncapsulationError`, `DecapsulationError` | The algorithm operation failed |
| `GuardedKeyAllocationError` | Protected memory is not available, or a guarded operation failed |
| `GuardedKeyDestroyedError` | The guarded secret key is destroyed |

The package also exports `ErrKeyTypeMismatch` and `ErrGuardedKeyDestroyed`, but no function returns them. Match
`KeyTypeMismatchError` and `GuardedKeyDestroyedError` instead.
