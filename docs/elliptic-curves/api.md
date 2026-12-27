# Elliptic curves: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/ecc`, `pkg/crypto/keyops` and `pkg/crypto/elligator`. The behavior is in [engineering.md](engineering.md).

## Key interfaces

```go
type ECPublicKeyable interface {
    Serialize() []byte      // 0x05 || 32-byte key
    Type() int              // DjbType
    PublicKey() [32]byte    // raw 32-byte Montgomery x-coordinate
    IsCanonical() bool      // torsion-free and in range
}

type ECPrivateKeyable interface {
    Serialize() [32]byte
    Type() int
}

const DjbType = 0x05
const KeySize int = 33 // length of a serialized public key, with the type byte
```

## Make and read keys

`GenerateGuardedKeyPair` is the recommended way to make a key.

```go
func GenerateGuardedKeyPair() (*GuardedECKeyPair, error)
func GenerateKeyPair() (*ECKeyPair, error)
func KeyPairFromBytes(pubBytes []byte, privBytes [32]byte) (*ECKeyPair, error)
func DecodePoint(bytes []byte, offset int) (ECPublicKeyable, error)
```

## Public key

```go
func NewDjbECPublicKey(publicKey [32]byte) *DjbECPublicKey
func (d *DjbECPublicKey) Equal(other *DjbECPublicKey) bool
func (d *DjbECPublicKey) ScalarIsInRange() bool
```

`DjbECPublicKey` also has the methods of `ECPublicKeyable`.

## Private key

```go
func NewGuardedECPrivateKey(data [32]byte) (*GuardedECPrivateKey, error)
func NewGuardedECPrivateKeyFromSecret(s *secret.Secret32) *GuardedECPrivateKey
func (g *GuardedECPrivateKey) Sign(rand io.Reader, message []byte) ([64]byte, error)
func (g *GuardedECPrivateKey) VRFSign(rand io.Reader, message []byte) ([]byte, []byte, error)
func (g *GuardedECPrivateKey) Agreement(peerPublic [32]byte) (*secret.Secret32, error)
func (g *GuardedECPrivateKey) PublicKey() [32]byte
func (g *GuardedECPrivateKey) Serialize() [32]byte
func (g *GuardedECPrivateKey) Type() int
func (g *GuardedECPrivateKey) Secret32() *secret.Secret32
func (g *GuardedECPrivateKey) Clone() (*GuardedECPrivateKey, error)
func (g *GuardedECPrivateKey) Zeroize()
func (g *GuardedECPrivateKey) Destroy()
func (g *GuardedECPrivateKey) IsDestroyed() bool
```

`GuardPrivateKey` copies any private key into a `secret.Secret`. It returns the zero `secret.Secret` for a nil key. The caller destroys the result.

```go
func GuardPrivateKey(key ECPrivateKeyable) (secret.Secret, error)
```

`DjbECPrivateKey` is for test vectors.

```go
func NewDjbECPrivateKey(key [32]byte) *DjbECPrivateKey
func (d *DjbECPrivateKey) PrivateKey() [32]byte
func (d *DjbECPrivateKey) Serialize() [32]byte
func (d *DjbECPrivateKey) Type() int
func (d *DjbECPrivateKey) Zeroize()
```

## Key pairs

```go
func NewGuardedECKeyPair(pub ECPublicKeyable, priv *GuardedECPrivateKey) *GuardedECKeyPair
func (g *GuardedECKeyPair) PublicKey() ECPublicKeyable
func (g *GuardedECKeyPair) PrivateKey() ECPrivateKeyable
func (g *GuardedECKeyPair) GuardedPrivateKey() *GuardedECPrivateKey
func (g *GuardedECKeyPair) KeyOps() keyops.PrivateKey
func (g *GuardedECKeyPair) ZeroizePrivateKey()

func NewECKeyPair(publicKey ECPublicKeyable, privateKey ECPrivateKeyable) *ECKeyPair
func (e *ECKeyPair) PublicKey() ECPublicKeyable
func (e *ECKeyPair) PrivateKey() ECPrivateKeyable
func (e *ECKeyPair) ZeroizePrivateKey()
```

## XEdDSA

```go
func CalculateSignature(signingKey ECPrivateKeyable, message []byte) ([64]byte, error)
func CalculateSignatureWithRandomness(signingKey ECPrivateKeyable, message []byte, randomness [64]byte) ([64]byte, error)
func VerifySignature(signingKey ECPublicKeyable, message []byte, signature [64]byte) bool
```

## VXEdDSA

`VXEdDSASign` returns the signature and the VRF output. `VXEdDSAVerify` returns the result and the VRF output.

```go
func VXEdDSASign(key ECPrivateKeyable, message []byte) ([]byte, []byte, error)
func VXEdDSAVerify(key ECPublicKeyable, message, signature []byte) (bool, []byte, error)

const VXEdDSASignatureSize = 96
const VRFOutputSize = 32
```

## Shared secret on plain arrays

This function is in `pkg/kdf`.

```go
func CalculateSharedSecret(theirKey, ourKey [32]byte) ([32]byte, error)
```

## Interfaces for external keys

These types are in `pkg/crypto/keyops`. Every interface below except `Encapsulator` also has `Destroy()`.

```go
type Signer interface {
    Sign(rand io.Reader, message []byte) ([64]byte, error)
    PublicKey() [32]byte
}

type VRFSigner interface {
    Signer
    VRFSign(rand io.Reader, message []byte) (signature []byte, vrfOutput []byte, err error)
}

type KeyAgreement interface {
    Agreement(peerPublic [32]byte) (*secret.Secret32, error)
    PublicKey() [32]byte
}

type PrivateKey interface {
    Signer
    KeyAgreement
}

type Decapsulator interface {
    Decapsulate(ciphertext []byte) (*secret.Secret32, error)
}

type Encapsulator interface {
    Encapsulate() (*secret.Secret32, []byte, error)
}

type RSASigner interface {
    crypto.Signer
}

func NewSoftwareRSASigner(key *rsa.PrivateKey) (RSASigner, error)
```

`NewSoftwareRSASigner` returns a `*SoftwareRSASigner`. It keeps the key that it gets, and `Destroy()` makes that key unusable.

An implementation reports a failure with one of these constructors:

```go
func NewSignatureError(cause string) *Error
func NewDHError(cause string) *Error
func NewDecapsulationError(cause string) *Error
func NewKeyDestroyedError(cause string) *Error
func NewUnsupportedOperationError(cause string) *Error
```

An implementation that cannot export its key returns the `ErrHardwareKeyExport` value, which has no constructor. The error values and types of `pkg/ecc` and `pkg/crypto/keyops` are in [engineering.md](engineering.md#errors).

## Inverse Elligator map

This function is in `pkg/crypto/elligator`.

```go
func ElligatorRistrettoFlavorInverse(encoded []byte) (mask uint8, candidates [8][32]byte, ok bool)
```

It finds the field elements that the ristretto Elligator map sends to the given 32-byte ristretto point. Bit `i` of `mask` is set if `candidates[i]` is valid. `ok` is false if the point encoding is not valid.
