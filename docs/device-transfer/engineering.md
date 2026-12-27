# Device transfer: engineering

> **Status: NORMATIVE** · Scope: exported surface, certificate template, zeroization and errors of `pkg/devicetransfer` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Design and boundaries are in [architecture.md](architecture.md).

## RSA key generation

`CreateRSAPrivateKey(bits, format)` generates an RSA private key and returns it as DER bytes.

| `bits` | Result |
|---|---|
| zero or less | `DefaultKeyBits`, 4096 |
| 1 to 2047 | an error that matches `ErrInvalidKeySize` |
| `MinKeyBits` (2048) or more | a key of that size |

The format is `KeyFormatPKCS8` or `KeyFormatPKCS1`.

`CreateRSAPrivateKeyPEM(bits, format)` returns the same key as PEM. The block type is `PRIVATE KEY` for PKCS#8 and `RSA PRIVATE KEY` for PKCS#1.

`GenerateRSASigner(bits)` returns a `keyops.RSASigner`, which is a `crypto.Signer` with a `Destroy()` method. A size below `MinKeyBits` becomes `DefaultKeyBits`; this function does not return `ErrInvalidKeySize`. `Destroy` can be called more than once.

## Zeroization

Before it returns, also when the encoding fails, `CreateRSAPrivateKey` overwrites the private exponent `D`, the CRT parameters `Dp`, `Dq` and `Qinv`, and every prime factor. `zeroizeBigInt` overwrites the backing words of each `big.Int` before it calls `SetInt64(0)`. `SetInt64(0)` alone would leave the old words in memory.

`CreateRSAPrivateKeyPEM` zeroizes the intermediate DER bytes. The caller must zeroize the DER or PEM bytes that these functions return.

## Self-signed certificates

| Function | Input | Output | Signer lifetime |
|---|---|---|---|
| `CreateSelfSignedCert` | DER private key, name, validity in days | DER certificate | created and destroyed inside the call |
| `CreateSelfSignedCertWithSigner` | `keyops.RSASigner`, name, validity in days | DER certificate | owned by the caller |
| `CreateSelfSignedCertPEM` | PEM private key, name, validity in days | PEM certificate, block type `CERTIFICATE` | created and destroyed inside the call |

The private key is parsed as PKCS#8 first and as PKCS#1 second. A key that is not RSA is rejected. `CreateSelfSignedCertPEM` zeroizes the decoded PEM block after use.

The certificate has these fields:

| Field | Value |
|---|---|
| Serial number | 128 random bits |
| Subject | common name (the caller's name), organization `Signal Foundation`, organizational unit `Device Transfer`, in that order |
| Not before | now minus 24 hours |
| Not after | now plus the validity in days |
| Signature | SHA-256 with RSA |

The subject is built from `ExtraNames` only, because the order of the names must match the Rust reference implementation. The template omits `KeyUsage`, `ExtKeyUsage` and `BasicConstraintsValid`.

## Errors

Every error is an `*Error`. `errors.Is` matches by kind against these sentinels, and `Unwrap` returns the cause.

| Sentinel | Condition |
|---|---|
| `ErrInvalidKeySize` | `CreateRSAPrivateKey` or `CreateRSAPrivateKeyPEM` got a key size of 1 to 2047 |
| `ErrKeyGeneration` | RSA key generation failed |
| `ErrUnsupportedFormat` | unknown key format |
| `ErrKeyParsing` | the private key does not parse, or is not RSA |
| `ErrCertCreation` | certificate creation failed |
| `ErrPEMDecode` | the input holds no PEM block |
| `ErrNilSigner` | the signer is nil |
