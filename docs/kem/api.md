# KEM: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/kem`. The behavior is in [engineering.md](engineering.md).

## KEM interface

```go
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

Use `DeserializePublicKey` for a key from a peer.

```go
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

Use `DeserializeCiphertext` for a ciphertext from a peer.

```go
func NewCiphertext(keyType KeyType, data []byte) *Ciphertext
func DeserializeCiphertext(serialized []byte) (*Ciphertext, error)
func (c *Ciphertext) Type() KeyType
func (c *Ciphertext) Serialize() []byte
func (c *Ciphertext) Data() []byte
```

## Guarded secret key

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

## Guarded shared secret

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
