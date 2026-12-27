# Device transfer: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/devicetransfer`. The behavior is in [engineering.md](engineering.md).

## Generate a key

```go
const DefaultKeyBits = 4096
const MinKeyBits = 2048

type KeyFormat int

const (
    KeyFormatPKCS8 KeyFormat = iota
    KeyFormatPKCS1
)

func CreateRSAPrivateKey(bits int, format KeyFormat) ([]byte, error)
func CreateRSAPrivateKeyPEM(bits int, format KeyFormat) ([]byte, error)
func GenerateRSASigner(bits int) (keyops.RSASigner, error)
```

`CreateRSAPrivateKey` returns DER. `CreateRSAPrivateKeyPEM` returns PEM. Both use `DefaultKeyBits` for a key size of zero or less, and return `ErrInvalidKeySize` for a key size of 1 to 2047.

`GenerateRSASigner` returns a signer and no key bytes. It uses `DefaultKeyBits` for every key size below `MinKeyBits`, and does not return `ErrInvalidKeySize`. `keyops.RSASigner` in `pkg/crypto/keyops` is a `crypto.Signer` with a `Destroy` method. Call `Destroy` after use.

## Create a certificate

```go
func CreateSelfSignedCert(privateKeyDER []byte, name string, validDays int) ([]byte, error)
func CreateSelfSignedCertPEM(privateKeyPEM []byte, name string, validDays int) ([]byte, error)
func CreateSelfSignedCertWithSigner(signer keyops.RSASigner, name string, validDays int) ([]byte, error)
```

| Function | Key input | Result |
|---|---|---|
| `CreateSelfSignedCert` | DER, PKCS#8 or PKCS#1 | DER |
| `CreateSelfSignedCertPEM` | PEM, PKCS#8 or PKCS#1 | PEM |
| `CreateSelfSignedCertWithSigner` | a signer | DER |

`name` is the common name. `validDays` is not checked, so pass a positive number. The certificate fields are in [engineering.md](engineering.md#self-signed-certificates).

With key bytes, wipe the key after use:

```go
keyDER, err := devicetransfer.CreateRSAPrivateKey(devicetransfer.DefaultKeyBits, devicetransfer.KeyFormatPKCS8)
if err != nil {
    return err
}
defer crypto.Zeroize(keyDER) // pkg/util/crypto

certDER, err := devicetransfer.CreateSelfSignedCert(keyDER, "Device transfer", 1)
```

With a signer:

```go
signer, err := devicetransfer.GenerateRSASigner(devicetransfer.DefaultKeyBits)
if err != nil {
    return err
}
defer signer.Destroy()

certDER, err := devicetransfer.CreateSelfSignedCertWithSigner(signer, "Device transfer", 1)
```

## Errors

```go
type Error struct {
    // no exported fields
}

func (e *Error) Error() string
func (e *Error) Is(target error) bool
func (e *Error) Unwrap() error
```

Match the kind with `errors.Is` and one of these sentinels:

| Sentinel | Condition |
|---|---|
| `ErrInvalidKeySize` | `CreateRSAPrivateKey` or `CreateRSAPrivateKeyPEM` got a key size of 1 to 2047 |
| `ErrUnsupportedFormat` | the `KeyFormat` is not one of the two constants |
| `ErrKeyGeneration` | the key cannot be generated or encoded |
| `ErrKeyParsing` | the DER is not an RSA private key |
| `ErrPEMDecode` | the input has no PEM block |
| `ErrCertCreation` | the certificate cannot be created |
| `ErrNilSigner` | the signer is nil |

`Unwrap` returns the cause, or nil when there is none.

```go
if errors.Is(err, devicetransfer.ErrKeyParsing) {
    // The bytes are not a usable RSA private key.
}
```
