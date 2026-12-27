# Crypto primitives: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/cipher`, `pkg/kdf` and `pkg/incrementalmac`. The behavior is in [engineering.md](engineering.md).

## AES-256-CBC

The two pairs give the same output. They differ in parameter order, and in the error for a wrong key size or a ciphertext shorter than 16 bytes.

```go
func Encrypt(iv, key, plaintext []byte) ([]byte, error)
func Decrypt(iv, key, ciphertext []byte) ([]byte, error)

func AESCBCEncrypt(key, iv, plaintext []byte) ([]byte, error)
func AESCBCDecrypt(key, iv, ciphertext []byte) ([]byte, error)
```

## AES-256-CTR

The one-shot functions use a zero nonce and start the counter at 0.

```go
func AESCTREncrypt(key, plaintext []byte) ([]byte, error)
func AESCTRDecrypt(key, ciphertext []byte) ([]byte, error)
```

The streaming type takes a 12-byte nonce (`AES256CTRNonceSize`) and a first counter value. `Process` works in place, and is the same for encryption and decryption.

```go
func NewAES256CTR(key, nonce []byte, initCtr uint32) (*AES256CTR, error)
func (c *AES256CTR) Process(buf []byte) error
```

## AES-256-GCM

The one-shot functions keep the tag at the end of the ciphertext.

```go
func AESGCMEncrypt(key, nonce, plaintext, aad []byte) ([]byte, error)
func AESGCMDecrypt(key, nonce, ciphertext, aad []byte) ([]byte, error)
```

The two types below accept the data in parts and keep the tag separate.

```go
func NewAES256GCMEncryption(key, nonce, aad []byte) (*AES256GCMEncryption, error)
func (e *AES256GCMEncryption) Encrypt(buf []byte)
func (e *AES256GCMEncryption) ComputeTag() (ciphertext []byte, tag [AESGCMTagSize]byte, err error)

func NewAES256GCMDecryption(key, nonce, aad []byte) (*AES256GCMDecryption, error)
func (d *AES256GCMDecryption) Decrypt(buf []byte)
func (d *AES256GCMDecryption) VerifyTag(tag []byte) ([]byte, error)
```

## AES-256-GCM-SIV

`NewAESGCMSIV` returns the standard `crypto/cipher.AEAD` interface. The one-shot functions keep the 16-byte tag at the end of the ciphertext.

```go
func NewAESGCMSIV(key []byte) (cipher.AEAD, error)

func AESGCMSIVEncrypt(key, nonce, plaintext, aad []byte) ([]byte, error)
func AESGCMSIVDecrypt(key, nonce, ciphertext, aad []byte) ([]byte, error)
```

## HPKE

`HPKESender` and `HPKEReceiver` are interfaces. They use the Signal wire format with the type byte.

```go
func NewHPKESender(recipientPub []byte) (HPKESender, error)
// HPKESender:   Seal(info, aad, plaintext []byte) ([]byte, error)

func NewHPKEReceiver(recipientPriv []byte) (HPKEReceiver, error)
// HPKEReceiver: Open(info, aad, ciphertext []byte) ([]byte, error)
//               Zeroize()
```

The one-shot functions keep `enc` separate and add no type byte.

```go
func HPKESeal(recipientPub []byte, info, aad, plaintext []byte) (enc, ciphertext []byte, err error)
func HPKEOpen(recipientPriv, enc []byte, info, aad, ciphertext []byte) ([]byte, error)
func HPKEGenerateKeyPair() (privateKey, publicKey []byte, err error)
```

## HKDF

```go
func Extract(ikm, salt []byte) []byte
func Expand(prk, info []byte, outputLength int) ([]byte, error)
func DeriveSecrets(inputKeyMaterial, salt, info []byte, outputLength int) ([]byte, error)
```

`KeyMaterial` holds derived bytes.

```go
type KeyMaterial struct {
    CipherKey []byte
    MacKey    []byte
    IV        []byte
}
func (k *KeyMaterial) Zeroize()
```

`pkg/kdf` also exports `CalculateSharedSecret`. See [elliptic curves](../elliptic-curves/api.md).

## Incremental MAC

`Update` returns the number of MACs that the call produced. `Finalize` returns every MAC, with the final one last. `Bytes` joins them.

```go
func New(key []byte, chunkSize int) (*Incremental, error)
func NewWithHash(key []byte, chunkSize int, h crypto.Hash) (*Incremental, error)
func (inc *Incremental) Update(data []byte) (int, error)
func (inc *Incremental) Finalize() ([][]byte, error)
func (inc *Incremental) Bytes() []byte
func (inc *Incremental) Destroy()
```

`Validating` checks the data against MACs that the caller already has.

```go
func NewValidating(key []byte, chunkSize int, macs [][]byte) (*Validating, error)
func NewValidatingWithHash(key []byte, chunkSize int, macs [][]byte, h crypto.Hash) (*Validating, error)
func (v *Validating) UpdateValidated(data []byte) (validated int, err error)
func (v *Validating) FinalizeValidated() (pending int, err error)
func (v *Validating) Destroy()
```

These functions choose a chunk size. `CalculateChunkSize` is the older form, for SHA-256 only.

```go
func CalculateChunkSizeForHash(dataLength int64, h crypto.Hash) int
func CalculateChunkSize(dataLength int64) int
```

`Validating.Update(data []byte) error` and `Validating.Finalize() error` are deprecated. They return only the error of the two methods above.
