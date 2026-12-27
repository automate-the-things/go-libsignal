# ZK credentials: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/zkcredential`. The behavior is in [engineering.md](engineering.md).

## System parameters and keys

```go
func GetSystemParams() *SystemParams
func GetLegacySystemParams() *LegacySystemParams

func GenerateCredentialKeyPair(randomness [RandomnessLen]byte) *CredentialKeyPair
func GenerateCredentialKeyPairFromSHO(sho *ShoExt) *CredentialKeyPair
func GenerateCredentialKeyPairFromSHOWithStorage(sho *ShoExt, storageLen int, numAttrs int) *CredentialKeyPair
func (ckp *CredentialKeyPair) PrivateKey() *CredentialPrivateKey
func (ckp *CredentialKeyPair) PublicKey() *CredentialPublicKey
func (ckp *CredentialKeyPair) Zeroize()

func CredentialPublicKeyFromPrivate(priv *CredentialPrivateKey) *CredentialPublicKey
func (cpk *CredentialPublicKey) GetI(numAttrs int) *ristretto255.Element
func (pk *CredentialPrivateKey) CredentialCore(M []*ristretto255.Element, sho *ShoExt) (*Credential, error)
func (pk *CredentialPrivateKey) Zeroize()
```

## Attributes and encryption

```go
type PublicAttribute interface {
	HashInto(sho *ShoExt)
}

type Attribute interface {
	AsPoints() [2]*ristretto255.Element
}

type RevealedAttribute interface {
	AsPoint() *ristretto255.Element
}

type Domain interface {
	ID() string
	Ga() [2]*ristretto255.Element
}

func DeriveDefaultGeneratorPoints(domainID string) [2]*ristretto255.Element
func DeriveKeyPair(sho *ShoExt, domain Domain) (*KeyPair, error)
func InverseKeyPair(other *KeyPair, newDomain Domain) (*KeyPair, error)

func (kp *KeyPair) Encrypt(attr Attribute) *Ciphertext
func (kp *KeyPair) EncryptArbitrary(attr Attribute) *Ciphertext
func (kp *KeyPair) DecryptToSecondPoint(ct *Ciphertext) (*ristretto255.Element, error)
func (kp *KeyPair) Equal(other *KeyPair) bool

func (pk *PublicKey) DomainID() string
func (pk *PublicKey) Ga() [2]*ristretto255.Element
func (pk *PublicKey) Equal(other *PublicKey) bool

func (ct *Ciphertext) AsPoints() [2]*ristretto255.Element
func (ct *Ciphertext) Equal(other *Ciphertext) bool
```

The built-in attributes are:

- `PublicAttribute`: `PublicAttributeBytes`, `PublicAttributeU32` and `PublicAttributeU64`.
- `Attribute`: `PointPairAttribute` and `*Ciphertext`.
- `RevealedAttribute`: `*PointAttribute` and `RoomId`.

`RoomCredentialLabel` is the label that goes with `RoomId`.

## Issuance

```go
func NewIssuanceProofBuilder(label []byte) *IssuanceProofBuilder
func NewIssuanceProofBuilderWithMessage(label []byte, message []byte) *IssuanceProofBuilder
func (b *IssuanceProofBuilder) AddPublicAttribute(attr PublicAttribute) *IssuanceProofBuilder
func (b *IssuanceProofBuilder) AddAttribute(attr Attribute) error
func (b *IssuanceProofBuilder) Issue(keyPair *CredentialKeyPair, randomness [RandomnessLen]byte) (*IssuanceProof, error)
func (b *IssuanceProofBuilder) Verify(publicKey *CredentialPublicKey, proof *IssuanceProof) (*Credential, error)
```

With a message, the proof is also bound to that message. The server and the client must use the same one.

Use each builder for one `Issue` or one `Verify` call. The call changes the state of the builder, so a second call does not match the first. The same is true of the blinded builder and of the presentation verifier. Do not use a builder after `AddAttribute` returned an error.

The server issues:

```go
builder := zkcredential.NewIssuanceProofBuilder(label)
builder.AddPublicAttribute(publicAttr)
if err := builder.AddAttribute(someHiddenAttr); err != nil {
	return err // more than 6 hidden points: *ErrTooManyHiddenAttributes
}
proof, err := builder.Issue(keyPair, randomness)
```

The client verifies:

```go
builder := zkcredential.NewIssuanceProofBuilder(label)
builder.AddPublicAttribute(publicAttr)
if err := builder.AddAttribute(someHiddenAttr); err != nil {
	return err
}
credential, err := builder.Verify(publicKey, proof)
```

## Blind issuance

```go
func GenerateBlindingKeyPair(sho *ShoExt) (*BlindingKeyPair, error)
func (bkp *BlindingKeyPair) Encrypt(attr Attribute, sho *ShoExt) (*BlindedAttribute, error)
func (bkp *BlindingKeyPair) Blind(attr RevealedAttribute, sho *ShoExt) (*BlindedPoint, error)
func (bkp *BlindingKeyPair) Zeroize()
func (bpk *BlindingPrivateKey) Zeroize()
func (ba *BlindedAttribute) StripNonce() *BlindedAttributeWithoutNonce
func (bp *BlindedPoint) StripNonce() *BlindedPointWithoutNonce

func NewBlindedIssuanceProofBuilder(inner *IssuanceProofBuilder) *BlindedIssuanceProofBuilder
func (b *BlindedIssuanceProofBuilder) AddBlindedAttribute(attr *BlindedAttributeWithoutNonce) error
func (b *BlindedIssuanceProofBuilder) AddBlindedRevealedAttribute(attr *BlindedPointWithoutNonce) error
func (b *BlindedIssuanceProofBuilder) Issue(keyPair *CredentialKeyPair, blindingKey *BlindingPublicKey, randomness [RandomnessLen]byte) (*BlindedIssuanceProof, error)
func (b *BlindedIssuanceProofBuilder) Verify(publicKey *CredentialPublicKey, blindingKeyPair *BlindingKeyPair, proof *BlindedIssuanceProof) (*Credential, error)
```

The client prepares the request:

```go
sho := zkcredential.NewShoHmacSha256Ext("...")
defer sho.Zeroize()
sho.AbsorbAndRatchet(randomness[:])
blindingKeyPair, err := zkcredential.GenerateBlindingKeyPair(sho)
if err != nil {
	return err
}
blindedAttr, err := blindingKeyPair.Encrypt(attr, sho)
if err != nil {
	blindingKeyPair.Zeroize()
	return err
}
request := blindedAttr.StripNonce()
```

The server issues:

```go
inner := zkcredential.NewIssuanceProofBuilder(label)
inner.AddPublicAttribute(publicAttr)
builder := zkcredential.NewBlindedIssuanceProofBuilder(inner)
if err := builder.AddBlindedAttribute(request); err != nil {
	return err
}
proof, err := builder.Issue(keyPair, blindingPublicKey, randomness)
```

The client builds the same builder, verifies and unblinds in one call:

```go
credential, err := clientBuilder.Verify(publicKey, blindingKeyPair, proof)
blindingKeyPair.Zeroize() // also when err is not nil
```

The client owns the blinding key pair. The server owns the credential key pair. The owner calls `Zeroize` when it no longer needs the key pair.

## Presentation

```go
func NewPresentationProofBuilder(label []byte) *PresentationProofBuilder
func NewPresentationProofBuilderWithMessage(label []byte, message []byte) *PresentationProofBuilder
func (b *PresentationProofBuilder) AddAttribute(attr Attribute, key *KeyPair)
func (b *PresentationProofBuilder) AddAttributeWithoutVerifiedKey(attr Attribute, key *KeyPair)
func (b *PresentationProofBuilder) AddRevealedAttribute(attr RevealedAttribute)
func (b *PresentationProofBuilder) Present(publicKey *CredentialPublicKey, credential *Credential, randomness [RandomnessLen]byte) (*PresentationProof, error)

func NewPresentationProofVerifier(label []byte) *PresentationProofVerifier
func NewPresentationProofVerifierWithMessage(label []byte, message []byte) *PresentationProofVerifier
func (v *PresentationProofVerifier) AddPublicAttribute(attr PublicAttribute)
func (v *PresentationProofVerifier) AddAttribute(attr Attribute, key *PublicKey)
func (v *PresentationProofVerifier) AddAttributeWithoutVerifiedKey(attr Attribute, keyID string)
func (v *PresentationProofVerifier) AddRevealedAttribute(attr RevealedAttribute)
func (v *PresentationProofVerifier) Verify(keyPair *CredentialKeyPair, proof *PresentationProof) error
```

A `PresentationProof` holds the proof bytes in `PokshoProof` and its commitment points in `Commitments`, a `PresentationProofCommitments`.

The client presents:

```go
builder := zkcredential.NewPresentationProofBuilder(label)
builder.AddAttribute(attr, encryptionKeyPair) // the plaintext attribute
proof, err := builder.Present(publicKey, credential, randomness)
```

The server verifies:

```go
verifier := zkcredential.NewPresentationProofVerifier(label)
verifier.AddPublicAttribute(publicAttr)
verifier.AddAttribute(ciphertext, encryptionPublicKey)
err := verifier.Verify(keyPair, proof)
```

The verifier must supply the same public attributes as the issuer, in the same order. The presentation builder has no method for public attributes: the client does not add them.

## Endorsements

```go
func GenerateServerRootKeyPair(randomness [RandomnessLen]byte) (*ServerRootKeyPair, error)
func ServerRootKeyPairFromRaw(sk *ristretto255.Scalar) *ServerRootKeyPair
func (rkp *ServerRootKeyPair) PublicKey() *ServerRootPublicKey
func (rkp *ServerRootKeyPair) DeriveKey(tagInfo *ShoExt) (*ServerDerivedKeyPair, error)
func ServerRootPublicKeyFromRaw(PK *ristretto255.Element) *ServerRootPublicKey
func (rpk *ServerRootPublicKey) DeriveKey(tagInfo *ShoExt) (*ServerDerivedPublicKey, error)

func IssueEndorsements(hiddenPoints []*ristretto255.Element, privateKey *ServerDerivedKeyPair, randomness [RandomnessLen]byte) (*EndorsementResponse, error)
func (er *EndorsementResponse) Receive(hiddenPoints []*ristretto255.Element, serverPublicKey *ServerDerivedPublicKey) (*ReceivedEndorsements, error)

func DefaultEndorsement() *Endorsement
func CombineEndorsements(endorsements []*Endorsement) *Endorsement
func (e *Endorsement) CombineWith(other *Endorsement) *Endorsement
func (e *Endorsement) Remove(other *Endorsement) *Endorsement
func (e *Endorsement) Compress() *CompressedEndorsement
func (ce *CompressedEndorsement) Decompress() (*Endorsement, error)

func NewClientDecryptionKeyForFirstPoint(key *KeyPair) *ClientDecryptionKey
func NewClientDecryptionKeyFromBlinding(scalar *ristretto255.Scalar) *ClientDecryptionKey
func (e *Endorsement) ToToken(clientKey *ClientDecryptionKey) []byte
func (dk *ServerDerivedKeyPair) Verify(point *ristretto255.Element, token []byte) error
```

`DefaultEndorsement` returns the identity: combining with it changes nothing.

The server issues:

```go
rootKeyPair, err := zkcredential.GenerateServerRootKeyPair(rootRandomness)
if err != nil {
	return err
}
derivedKeyPair, err := rootKeyPair.DeriveKey(tagInfo)
if err != nil {
	return err
}
response, err := zkcredential.IssueEndorsements(hiddenPoints, derivedKeyPair, randomness)
```

The client receives, combines and makes a token:

```go
received, err := response.Receive(hiddenPoints, derivedPublicKey)
if err != nil {
	return err
}
clientKey := zkcredential.NewClientDecryptionKeyForFirstPoint(clientKeyPair)
combined := zkcredential.CombineEndorsements(received.Decompressed)
token := combined.ToToken(clientKey)
```

The server verifies the token:

```go
err := derivedKeyPair.Verify(point, token)
```

## Wire formats

```go
func EncodeCredential(c *Credential) []byte
func DecodeCredential(data []byte) (*Credential, error)
func EncodeCiphertext(ct *Ciphertext) []byte
func DecodeCiphertext(data []byte) (*Ciphertext, error)
func EncodeIssuanceProof(p *IssuanceProof) []byte

func EncodeBlindingPublicKey(pk *BlindingPublicKey) []byte
func DecodeBlindingPublicKey(data []byte) (*BlindingPublicKey, error)
func EncodeBlindedPoint(bp *BlindedPoint) []byte
func DecodeBlindedPoint(data []byte) (*BlindedPoint, error)
func EncodeBlindedCredential(c *BlindedCredential) []byte
func DecodeBlindedCredential(data []byte) (*BlindedCredential, error)
func EncodeBlindedIssuanceProof(p *BlindedIssuanceProof) []byte
func DecodeBlindedIssuanceProof(data []byte) (*BlindedIssuanceProof, error)
func EncodeBlindedIssuanceProofBincode(p *BlindedIssuanceProof) []byte
func DecodeBlindedIssuanceProofBincode(data []byte) (*BlindedIssuanceProof, int, error)

func EncodePresentationProof(p *PresentationProof) []byte
func EncodePresentationProofBincode(p *PresentationProof) []byte
func DecodePresentationProofBincode(data []byte) (*PresentationProof, int, error)

func SerializeEndorsementResponse(r *EndorsementResponse) []byte
func DeserializeEndorsementResponse(data []byte) (*EndorsementResponse, error)
func ReadEndorsementResponse(data []byte) (*EndorsementResponse, []byte, error)
func ReadBincodeU64Len(data []byte, off int, elemSize int, fieldName string) (int, error)
```

`ReadEndorsementResponse` also returns the bytes after the response. Use it when the response is part of a larger object. `DecodeBlindedIssuanceProofBincode` and `DecodePresentationProofBincode` return the number of bytes that they read, and do not reject the bytes after them.

## ShoExt

```go
func NewShoExt(sho *poksho.SHO) *ShoExt
func NewShoHmacSha256Ext(label string) *ShoExt
func NewShoSha256Ext(label string) *ShoExt
func (s *ShoExt) AbsorbAndRatchet(data []byte)
func (s *ShoExt) SqueezeAndRatchet(outputLen int) []byte
func (s *ShoExt) Clone() *ShoExt
func (s *ShoExt) GetPoint() (*ristretto255.Element, error)
func (s *ShoExt) GetScalar() (*ristretto255.Scalar, error)
func (s *ShoExt) GetPointSingleElligator() (*ristretto255.Element, error)
func (s *ShoExt) MustGetPoint() *ristretto255.Element
func (s *ShoExt) MustGetScalar() *ristretto255.Scalar
func (s *ShoExt) MustGetPointSingleElligator() *ristretto255.Element
func PointFromSingleElligator(input []byte) (*ristretto255.Element, error)
```

`ShoExt` embeds `*poksho.SHO`, so it also has `Absorb`, `Ratchet`, `Squeeze` and `Zeroize`. See the [poksho API](../poksho/api.md).
