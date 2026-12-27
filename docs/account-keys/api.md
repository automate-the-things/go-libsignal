# Account keys: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/accountkeys`. The behavior is in [engineering.md](engineering.md), and the design is in [architecture.md](architecture.md).

`*secret.Secret` is the guarded memory type of `pkg/util/crypto/secret`. Call `Destroy` on each one that you get. For a type with a `Zeroize` method, call `Zeroize`.

## Account entropy pool

```go
const EntropyPoolLength = 64
const SVRKeyLength = 32

type AccountEntropyPool string

func GenerateAccountEntropyPool() (AccountEntropyPool, error)
func (p AccountEntropyPool) Validate() error
func (p AccountEntropyPool) DeriveSVRKey() (*secret.Secret, error)
func (p AccountEntropyPool) DeriveBackupKey() (*secret.Secret, error)
```

Call `Validate` on a pool that comes from a user or a file.

## PIN for the remote secret

```go
type PinHash struct {
    EncryptionKey *secret.Secret
    AccessKey     *secret.Secret
}

func HashPin(pin string, salt []byte) (*PinHash, error)
func VerifyPin(pin string, salt []byte, expectedAccessKey []byte) (bool, error)
func (h *PinHash) Zeroize()

func MakeSalt(username string, groupID uint64) [expectedSaltLength]byte
```

The salt must have 32 bytes. `MakeSalt` returns such a salt: `expectedSaltLength` is 32 and is not exported. A wrong PIN gives false without an error.

```go
salt := accountkeys.MakeSalt(username, groupID)
h, err := accountkeys.HashPin(pin, salt[:])
if err != nil {
    return err
}
defer h.Zeroize()
```

## PIN for the screen lock

```go
const LocalPinHashLength = 32

func LocalPinHash(pin string) (string, error)
func VerifyLocalPinHash(pin string, encodedHash string) (bool, error)
```

`LocalPinHash` makes a new random salt and returns a PHC string. Store this string and give it to `VerifyLocalPinHash`. A wrong PIN gives false without an error.

## Backup key

```go
const BackupKeyLength = 32

type BackupKey struct {
    // no exported fields
}

func NewBackupKey(data [BackupKeyLength]byte) BackupKey
func DeriveBackupKeyFromEntropyPool(pool AccountEntropyPool) (BackupKey, error)
func (k *BackupKey) Bytes() [BackupKeyLength]byte
func (k *BackupKey) Zeroize()
```

`NewBackupKey` copies the data into guarded memory, and panics if it cannot get this memory. `Bytes` returns a copy. Call it only on a key that you created and did not `Zeroize`: on an empty or zeroized key it returns 32 zero bytes without an error.

## Backup ID and derived keys

```go
const BackupIDLength = 16
const LocalBackupMetadataKeyLength = 32

type BackupId struct {
    // no exported fields
}

func NewBackupId(data [BackupIDLength]byte) BackupId
func (id *BackupId) Bytes() [BackupIDLength]byte
func (id *BackupId) Zeroize()

func (k *BackupKey) DeriveBackupId(aci []byte) (BackupId, error)
func (k *BackupKey) DeriveECKey(aciServiceIdBinary []byte) (*secret.Secret, error)
func (k *BackupKey) DeriveLocalBackupMetadataKey() (*secret.Secret, error)
```

`DeriveBackupId` needs the 16 bytes of the ACI. `DeriveECKey` takes the binary service ID of the ACI and does not check its length.

A derivation with an empty key returns `*ErrInvalidBackupKey`. A derivation after `Zeroize` returns an error that matches `secret.ErrSecretDestroyed` with `errors.Is`.

## Media keys

```go
const MediaIDLength = 15
const MediaEncryptionKeyLength = 64

func (k *BackupKey) DeriveMediaId(mediaName string) ([MediaIDLength]byte, error)
func (k *BackupKey) DeriveMediaEncryptionKeyData(mediaId [MediaIDLength]byte) (*secret.Secret, error)
func (k *BackupKey) DeriveThumbnailTransitEncryptionKeyData(mediaId [MediaIDLength]byte) (*secret.Secret, error)
```

Give the result of `DeriveMediaId` to the other two functions.

## Backup forward secrecy

```go
const BackupForwardSecrecyTokenLength = 32

func (k *BackupKey) DeriveForwardSecrecyPassword(salt []byte) (BackupForwardSecrecyPassword, error)
func (k *BackupKey) DeriveForwardSecrecyEncryptionKey(salt []byte) (BackupForwardSecrecyEncryptionKey, error)

type BackupForwardSecrecyPassword struct {
    // no exported fields
}

func (p *BackupForwardSecrecyPassword) Bytes() [32]byte
func (p *BackupForwardSecrecyPassword) Zeroize()

type BackupForwardSecrecyEncryptionKey struct {
    CipherKey *secret.Secret
    HMACKey   *secret.Secret
}

func (k *BackupForwardSecrecyEncryptionKey) Zeroize()

type BackupForwardSecrecyToken struct {
    // no exported fields
}

func NewBackupForwardSecrecyToken(data [BackupForwardSecrecyTokenLength]byte) BackupForwardSecrecyToken
func (t *BackupForwardSecrecyToken) Bytes() [BackupForwardSecrecyTokenLength]byte
func (t *BackupForwardSecrecyToken) Zeroize()
```

A `BackupForwardSecrecyToken` is held in ordinary memory. `NewBackupForwardSecrecyToken` copies its argument, and `Bytes` returns a copy. Call `Zeroize` on the token and wipe every copy after use. `BackupForwardSecrecyPassword` and `BackupId` are also held in ordinary memory, and their `Bytes` also returns a copy.

## Errors

The errors are structs and are returned as pointers. Match them with `errors.As`. An error with an `Err` field also has `Unwrap`.

| Error | Fields | Condition |
|---|---|---|
| `*ErrGeneratingRandomEntropy` | `Err` | the random generator or the guarded memory failed for a new pool |
| `*ErrEntropyPoolLength` | `Expected`, `Got` | the pool does not have 64 characters |
| `*ErrEntropyPoolInvalidChar` | `Position` | the pool has a character that is not allowed; `Position` is the byte offset |
| `*ErrEmptyPIN` | none | the PIN is empty, or has only whitespace |
| `*ErrInvalidSaltLength` | `Expected`, `Got` | the salt does not have 32 bytes |
| `*ErrGeneratingSalt` | `Err` | the random generator or the guarded memory failed for a new salt |
| `*ErrInvalidPHCString` | `Err` | the stored hash is not a valid PHC string; `Err` is one of the next three errors |
| `*ErrPHCInvalidFormat` | none | the PHC string has a wrong structure |
| `*ErrPHCInvalidSaltEncoding` | `Err` | the salt in the PHC string is not valid |
| `*ErrPHCInvalidHashEncoding` | `Err` | the hash in the PHC string is not valid |
| `*ErrInvalidACILength` | `Length` | the ACI does not have 16 bytes |
| `*ErrInvalidBackupKey` | `Expected`, `Got` | the backup key is empty |
| `*ErrSecuringSecret` | `Operation`, `Err` | derived data cannot be put in guarded memory or read from it |

`DeriveForwardSecrecyEncryptionKey` wraps the error of an empty or destroyed backup key in `*ErrSecuringSecret`.
