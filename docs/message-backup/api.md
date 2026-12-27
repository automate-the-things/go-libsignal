# Message backup: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/backup`. The behavior is in [engineering.md](engineering.md), and the design is in [architecture.md](architecture.md). The account entropy pool is in [Account keys: API](../account-keys/api.md).

## Derive the keys

```go
const BackupKeyLen = 32
const BackupIDLen = 16
const BackupForwardSecrecyTokenLen = 32

type BackupKey struct {
    // no exported fields
}
type BackupID struct {
    // no exported fields
}

func DeriveBackupKey(pool accountkeys.AccountEntropyPool) (*BackupKey, error)
func (bk *BackupKey) DeriveBackupID(aci protocol.ServiceId) (*BackupID, error)
func (bk *BackupKey) Zeroize()

func (b *BackupID) Bytes() []byte
func (b *BackupID) Zeroize()

func DeriveMessageBackupKey(bk *BackupKey, id *BackupID, forwardSecrecyToken []byte) (*MessageBackupKey, error)
```

Give nil as `forwardSecrecyToken` for a backup without forward secrecy. The length of the token is not checked. `Bytes` returns the memory of the `BackupID`, not a copy.

## Message backup key

```go
const HMACKeyLen = 32
const AESKeyLen = 32

type MessageBackupKey struct {
    HMACKey *secret.Secret
    AESKey  *secret.Secret
}

func NewMessageBackupKey(hmacKey, aesKey []byte) (*MessageBackupKey, error)
func (mk *MessageBackupKey) Zeroize()
```

`NewMessageBackupKey` copies the two slices. Call `Zeroize` on each key after use.

## Encrypt

```go
func NewFrameEncryptor(key *MessageBackupKey) *FrameEncryptor
func (fe *FrameEncryptor) EncryptFrames(w io.Writer, frames [][]byte) error
func (fe *FrameEncryptor) EncryptFramesModern(w io.Writer, frames [][]byte, meta *BackupMetadata) error
```

`EncryptFrames` writes the legacy format. `EncryptFramesModern` writes the format with the magic number and the metadata.

## Decrypt

```go
func NewFrameDecryptor(key *MessageBackupKey) *FrameDecryptor
func (fd *FrameDecryptor) DecryptFrames(r io.Reader) (_ [][]byte, err error)

func VerifyHMAC(key *MessageBackupKey, r io.Reader) error
```

`DecryptFrames` accepts both formats. `VerifyHMAC` accepts only the legacy format and does not decrypt.

```go
bk, err := backup.DeriveBackupKey(pool)
if err != nil {
    return err
}
defer bk.Zeroize()

id, err := bk.DeriveBackupID(aci)
if err != nil {
    return err
}
key, err := backup.DeriveMessageBackupKey(bk, id, nil)
if err != nil {
    return err
}
defer key.Zeroize()

frames, err := backup.NewFrameDecryptor(key).DecryptFrames(r)
```

## Read and validate

```go
const BackupInfoVersion1 = uint64(1)

type BackupReader struct {
    Purpose Purpose
    // and fields that are not exported
}

func NewBackupReader(r io.Reader, purpose Purpose) *BackupReader
func NewEncryptedBackupReader(key *MessageBackupKey, r io.Reader, purpose Purpose) (*BackupReader, error)
func (br *BackupReader) ReadNext() ([]byte, error)
func (br *BackupReader) ReadAll() ([][]byte, error)
func (br *BackupReader) ValidatedReadAll(purpose Purpose) (_ *ValidatedReadResult, err error)
```

`NewBackupReader` reads decrypted data. `ReadNext` returns nil without an error at the end. If `ReadAll` fails, it returns the frames before the error. `ValidatedReadAll` checks the purpose in its argument, not the `Purpose` field.

```go
type ValidatedReadResult struct {
    Info               *BackupInfoRaw
    Frames             [][]byte
    FoundUnknownFields []FoundUnknownField
}

func (r *ValidatedReadResult) Destroy()

type BackupInfoRaw struct {
    Version            uint64
    BackupTimeMs       uint64
    MediaRootBackupKey *secret.Secret
}

func (b *BackupInfoRaw) Destroy()
```

`Frames` does not include the first frame, which is in `Info`. Call `Destroy` on the result after use. This also destroys `Info`.

## Purpose

```go
type Purpose int

const (
    PurposeDeviceTransfer Purpose = 0
    PurposeRemoteBackup   Purpose = 1
)

func ParsePurpose(s string) (Purpose, error)
func (p Purpose) String() string
```

`String` returns `DeviceTransfer` or `RemoteBackup`, and `Purpose(n)` for another value. `ParsePurpose` does not accept these texts: it accepts `backup`, `remote_backup` and `remote-backup` for `PurposeRemoteBackup`, and `transfer`, `device_transfer` and `device-transfer` for `PurposeDeviceTransfer`.

## Unknown fields

```go
type FoundUnknownField struct {
    FrameIndex int
    Path       []PathPart
    Value      UnknownValue
}

func (f *FoundUnknownField) String() string

type PathPart struct {
    Kind      PathPartKind
    FieldName string
    Index     int
    Key       string
}

func (p PathPart) String() string
func FormatPath(parts []PathPart) string

type UnknownValue struct {
    Kind   UnknownValueKind
    Number int32
    Tag    uint32
}

func (u UnknownValue) String() string
```

| Type | Constants |
|---|---|
| `PathPartKind` | `PathPartField`, `PathPartRepeated`, `PathPartMapValue` |
| `UnknownValueKind` | `UnknownValueEnumValue`, `UnknownValueField` |

`ValidatedReadAll` finds unknown fields at the top level of each frame. It leaves `Path` empty and sets `Kind` to `UnknownValueField`. `Tag` is the full protobuf tag: the field number and the wire type. `FrameIndex` 0 is the `BackupInfo` frame.

## Metadata and format

```go
const MagicNumber = "SBACKUP\x01"
const MagicNumberLen = 8

type BackupMetadata struct {
    IV    []byte
    Pairs []ForwardSecrecyPair
}

type ForwardSecrecyPair struct {
    CT     []byte
    PWSalt []byte
}

func NewBackupMetadata(iv []byte, pairs []ForwardSecrecyPair) (*BackupMetadata, error)
func ValidateMetadata(m *BackupMetadata) error
func TestMetadata() *BackupMetadata

func IsMagicNumber(data []byte) bool
func IsCloseToMagicNumber(data []byte) bool
func ReadMagicNumber(r io.Reader) ([]byte, error)
func DetectFormat(r io.Reader) (magic []byte, isModern bool, err error)
```

`IV` has 12 bytes, `CT` has 48 bytes and `PWSalt` has 32 bytes. There are one or two pairs. `TestMetadata` returns fixed values for tests. Do not use it for a real backup.

`ReadMagicNumber` and `DetectFormat` consume 8 bytes of the reader.

## Delimited messages

```go
func NewVarintDelimitedReader(r io.Reader) *VarintDelimitedReader
func (v *VarintDelimitedReader) ReadNext() ([]byte, error)
func WriteVarintDelimited(w io.Writer, data []byte) error
```

`ReadNext` returns nil without an error at the end. The reader can read more bytes from `r` than the current message needs, so do not use `r` for other reads.

## Export helpers

```go
const HMACLen = 32
const AESIVSize = 16
const AESBlockSize = 16

func PaddedLength(contentLength uint32) uint32
func GzipCompress(data []byte) ([]byte, error)
func PadGzippedBucketed(data []byte) []byte
func AESCBCEncryptExport(key, iv, plaintext []byte) ([]byte, error)
func HMACChecksum(hmacKey, iv, encryptedContents []byte) []byte
```

`EncryptFrames` and `EncryptFramesModern` do all of these steps. Use the helpers only to build a file yourself. Do not give `PadGzippedBucketed` more than 4,294,967,295 bytes: its result is then not correct.

## Scramble a backup

```go
func ScrambleBackup(frames [][]byte) ([][]byte, error)
```

The input is decrypted frames, with the `BackupInfo` frame first. An empty input is an error.

`ScrambleBackup` replaces only the fields it recognizes. Every other field is copied to the output unchanged, so the output from a real backup must still be treated as sensitive.

## Scramble single values

```go
func NewScrambler() *Scrambler
func NewScramblerWithSeed(seed uint64) *Scrambler
func (s *Scrambler) ReplaceE164(e164 uint64) uint64
func (s *Scrambler) ReplaceServiceID(field []byte) []byte
func (s *Scrambler) NextUsername() string
func (s *Scrambler) RandomizeBytes(data []byte)
func (s *Scrambler) RandomizeString(str string) string
func (s *Scrambler) RandomizeUint64() uint64
func (s *Scrambler) RandomizeUint32() uint32
func (s *Scrambler) RandomUUID() []byte

func ScrambleContentType(contentType string) string
func ReplacementBodyText() string
func ReplacementEmoji() string
func ReplacementURL() string

func CryptoRandomUUID() ([]byte, error)
func CryptoRandomizeBytes(data []byte) error
func CryptoRandomUint64() (uint64, error)
func CryptoRandomUint32() (uint32, error)
```

The same seed gives the same output, so do not use a `Scrambler` to make secrets. The functions that start with `Crypto` use the system random generator. `RandomizeBytes` and `CryptoRandomizeBytes` change `data` in place.

## Errors

The errors are structs and are returned as pointers. Match them with `errors.As`, because many are wrapped in another error. An error with an `Err` field also has `Unwrap`.

### Keys

| Error | Fields | Condition |
|---|---|---|
| `*ErrInvalidEntropyPool` | `Err` | the entropy pool is not valid |
| `*ErrInvalidACIKind` | `Kind` | the service ID is not an ACI |
| `*ErrInvalidKeyLength` | `Field`, `Got`, `Want` | a key does not have 32 bytes |
| `*ErrDerivingKey` | `KeyType`, `Err` | a derivation failed, for example with an empty or destroyed key |
| `*ErrSecuringSecret` | `Operation`, `Err` | a key cannot be put in guarded memory |

### Encryption

| Error | Fields | Condition |
|---|---|---|
| `*ErrWritingFrame` | `Err` | a frame cannot be compressed |
| `*ErrClosingGzipWriter` | `Err` | the compression cannot be completed |
| `*ErrGeneratingIV` | `Err` | the random generator failed |
| `*ErrCreatingAESCipher` | `Err` | the AES key cannot be used; also for decryption |
| `*ErrWritingOutput` | `Field`, `Err` | the writer failed; `Field` names the part of the file |

### Decryption

| Error | Fields | Condition |
|---|---|---|
| `*ErrDecryptingBackup` | `Err` | `NewEncryptedBackupReader` failed; the cause is in `Err` |
| `*ErrReadingEncryptedData` | `Err` | the reader failed in `DecryptFrames` |
| `*ErrReadingHMACData` | `Err` | the reader failed in `VerifyHMAC` |
| `*ErrBackupTooLarge` | `MaxBytes` | the file is larger than the limit |
| `*ErrInvalidBackupMagic` | `Got` | the version in the magic number is unknown |
| `*ErrReadingMagicNumber` | `Err` | the reader has fewer than 8 bytes, or failed |
| `*ErrReadingMetadataLength` | `Err` | the length of the metadata is not valid |
| `*ErrReadingMetadata` | `Err` | the metadata is not complete |
| `*ErrMetadataValidation` | `Err` | the metadata is not valid; also for `EncryptFramesModern` |
| `*ErrDataTooShort` | `Length`, `MinLen` | the data is shorter than necessary |
| `*HMACMismatchError` | none | the HMAC is wrong |
| `*ErrCiphertextNotAligned` | `Length`, `BlockSize` | the ciphertext is empty or is not a multiple of the block size |
| `*ErrRemovingPadding` | `Err` | the padding cannot be removed |
| `*ErrEmptyUnpadData` | none | cause of `*ErrRemovingPadding`: there is no data; the check of the ciphertext comes first, so expect `*ErrCiphertextNotAligned` |
| `*ErrUnpadNotAligned` | `Length`, `BlockSize` | cause of `*ErrRemovingPadding`: wrong length; the check of the ciphertext comes first, so expect `*ErrCiphertextNotAligned` |
| `*ErrInvalidPadding` | none | cause of `*ErrRemovingPadding`: wrong padding bytes |
| `*ErrCreatingGzipReader` | `Err` | the decrypted data is not gzip data |
| `*ErrClosingGzipReader` | `Err` | the decompression cannot be completed |
| `*ErrReadingFrame` | `Err` | a decrypted frame cannot be read |
| `*ErrDecompressedSizeExceeded` | `MaxBytes` | the decompressed data is larger than the limit |

`*ForwardSecrecyError` is the error of `ValidateMetadata` and `NewBackupMetadata`:

```go
type ForwardSecrecyError struct {
    Kind    ForwardSecrecyErrorKind
    Message string
}
```

| `ForwardSecrecyErrorKind` | Condition |
|---|---|
| `ForwardSecrecyErrorMissingField` | there is no pair, or a field of a pair is empty |
| `ForwardSecrecyErrorInvalidLength` | a field has a wrong length |
| `ForwardSecrecyErrorTooManyPairs` | there are more than two pairs |
| `ForwardSecrecyErrorIO` | not used by the package |
| `ForwardSecrecyErrorInvalidData` | not used by the package |

### Frames and validation

| Error | Fields | Condition |
|---|---|---|
| `*ErrInvalidBackupInfo` | `Err` | the first frame is missing or not valid; `Err` is nil if it is missing |
| `*ErrUnsupportedBackupInfoVersion` | `Got`, `Want` | cause of `*ErrInvalidBackupInfo`: the version is not `BackupInfoVersion1` |
| `*ErrPurposeMismatch` | `Want`, `Got` | a remote backup has no media root key of 32 bytes |
| `*ErrInvalidFrame` | `Index`, `Err` | a later frame is not valid |
| `*ErrInvalidProtoWireFormat` | `WireType`, `Reason` | a protobuf field is not complete, or its wire type is not supported |
| `*ErrUnexpectedWireType` | `Field`, `WireType` | a known field has the wrong wire type |
| `*ErrTruncatedField` | `Field` | a field is shorter than its length says |
| `*ErrReadingDelimitedMessage` | `Err` | a message ends too early, or the reader failed |
| `*ErrReadingVarint` | `Err` | the reader failed at the length of a message |
| `*ErrInvalidVarint` | none | a varint is not valid |
| `*ErrVarintOverflow` | `Value`, `Max` | the length of a message is larger than the limit |
| `*FrameTooLargeError` | `Size`, `Max` | a frame is larger than the limit; the varint check comes first, so expect `*ErrVarintOverflow` |
| `*ErrWritingVarintLength` | `Err` | the writer failed at the length of a message |
| `*ErrWritingDelimitedMessage` | `Err` | the writer failed at the message |
| `*ErrUnknownPurpose` | `Value` | `ParsePurpose` does not know the text |

In `*ErrPurposeMismatch`, `Want` is the argument of `ValidatedReadAll` and `Got` is the `Purpose` field of the reader. The two can be equal.

### Export and scrambling

| Error | Fields | Condition |
|---|---|---|
| `*ExportError` | `Op`, `Err` | `GzipCompress` or `AESCBCEncryptExport` failed |
| `*ScramblerError` | `Op`, `Err` | the random generator failed in a function that starts with `Crypto` |
| `*ErrScrambleInvalidBackup` | `Reason` | `ScrambleBackup` got no frames, or a frame that is not valid |

## Types for your own validator

The package exports these types but does not return or call them.

```go
type Validator interface {
    ValidateBackupInfo(raw []byte) error
    ValidateFrame(raw []byte, frameIndex int) error
    Complete() error
    UnknownFields() []FoundUnknownField
}

type ValidationError struct {
    FrameIndex int
    Message    string
}

type ReadResult struct {
    Err                error
    FoundUnknownFields []FoundUnknownField
}

type Error struct {
    Kind    ErrorKind
    Message string
    Err     error
}

func (e *Error) Unwrap() error
```

The `ErrorKind` constants are `ErrorKindValidation`, `ErrorKindParse`, `ErrorKindNoFrames`, `ErrorKindInvalidProtobuf` and `ErrorKindHMACMismatch`.
