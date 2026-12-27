# Media sanitization: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/media` (MP4 and WebP) and `pkg/media/goextensions` (JPEG, PNG and GIF). The behavior is in [engineering.md](engineering.md). The choice between the packages is in [architecture.md](architecture.md#two-packages).

## Detect the type

```go
type MediaType int

func DetectMediaType(data []byte) MediaType

func (m MediaType) String() string
func (m MediaType) MIMEType() string
```

Each package has its own `MediaType` and its own `DetectMediaType`. The two types are not interchangeable.

| Package | Constants |
|---|---|
| `media` | `MediaTypeUnknown`, `MediaTypeMP4`, `MediaTypeWebP` |
| `goextensions` | `MediaTypeUnknown`, `MediaTypeJPEG`, `MediaTypePNG`, `MediaTypeGIF` |

`media.DetectMediaType` also detects JPEG, PNG and GIF and returns the deprecated constants for them (see [Deprecated](#deprecated)). `media.Validate` rejects these types with `ErrUnsupportedMediaType`.

`MIMEType` returns `application/octet-stream` for an unknown type.

## Validate MP4 and WebP

```go
func Validate(data []byte) (*ValidateResult, error)
func ValidateReader(r io.Reader) (*ValidateResult, error)
func ValidateMP4(data []byte) error
func ValidateWebP(data []byte) error

type ValidateResult struct {
    MediaType        MediaType
    Validated        []byte
    OriginalSize     int64
    MetadataStripped bool
    MoovOffset       int64
    MdatOffset       int64
}
```

`Validate` detects the type and checks the file. `ValidateReader` reads at most 100 MiB and then does the same. Use `Validated` as the output, not the input bytes. `MoovOffset` and `MdatOffset` are positions in `Validated`.

```go
result, err := media.Validate(data)
if err != nil {
    return err
}
send(result.Validated, result.MediaType.MIMEType())
```

## Sanitize one format

```go
func SanitizeWebP(input []byte) error
func SanitizeMP4(input []byte) (*SanitizedMetadata, error)
func SanitizeMP4WithCompoundedMdat(input []byte, cumulativeMdatBoxSize int) (*SanitizedMetadata, error)

type SanitizedMetadata struct {
    Metadata   []byte
    DataOffset int64
    DataLength int64
}
```

`SanitizeWebP` only checks the file. It returns no new bytes.

`SanitizeMP4` checks the file and returns what is needed to reorder it. `DataOffset` and `DataLength` give the `mdat` box in the original input.

- When `moov` comes after `mdat`, `Metadata` holds new `ftyp` and `moov` boxes with the chunk offsets moved. `Metadata` followed by the `mdat` box is a file with only these three boxes.
- When `moov` already comes before `mdat`, `Metadata` is nil. This means only that no reordering is needed. The input can still hold other top-level boxes, such as `free` or `udta`, and `SanitizeMP4` does not remove them.

```go
meta, err := media.SanitizeMP4(input)
if err != nil {
    return err
}
output := input // nil Metadata: no reordering needed, other boxes stay
if meta.Metadata != nil {
    output = append(meta.Metadata, input[meta.DataOffset:meta.DataOffset+meta.DataLength]...)
}
```

A caller that needs an output with only `ftyp`, `moov` and `mdat` in all cases uses `Validate` and its `Validated` bytes. `Validate` also rewrites `ftyp` and `moov` when no reordering is needed.

`SanitizeMP4WithCompoundedMdat` is for a file whose `mdat` box has size 0. `cumulativeMdatBoxSize` is the number of bytes from the start of the first `mdat` header to the end of the media data. It must be at least 8.

## Sanitize JPEG, PNG and GIF

These are in `pkg/media/goextensions`.

```go
func Sanitize(data []byte) (*SanitizeResult, error)
func SanitizeJPEG(data []byte) ([]byte, error)
func SanitizePNG(data []byte) ([]byte, error)
func ValidateGIF(data []byte) error

type SanitizeResult struct {
    MediaType        MediaType
    Sanitized        []byte
    OriginalSize     int64
    MetadataStripped bool
}
```

`Sanitize` detects the type and calls the function for it. What each function removes is in [engineering.md](engineering.md#pkgmediagoextensions).

```go
result, err := goextensions.Sanitize(data)
if err != nil {
    return err
}
send(result.Sanitized, result.MediaType.MIMEType())
```

## Errors

Some errors are sentinels. Match them with `errors.Is`.

| Sentinel | Package | Condition |
|---|---|---|
| `ErrDataTooShort` | both | the input is shorter than 3 bytes |
| `ErrUnsupportedMediaType` | both | the package does not handle the type |
| `ErrInvalidWebP` | `media` | the WebP input is shorter than its 12-byte header |
| `ErrInvalidMP4` | `media` | no function returns it |
| `ErrInvalidJPEG` | `goextensions` | the JPEG signature is missing |
| `ErrInvalidPNG` | `goextensions` | the PNG signature is missing |
| `ErrInvalidGIF` | `goextensions` | the GIF input is shorter than 6 bytes |

The sentinels of the two packages are different values, also when the names are the same.

The types of the sentinels are exported too. They have no fields: `ErrUnsupportedMediaTypeError`, `ErrDataTooShortError`, `ErrInvalidMP4Error`, `ErrInvalidWebPError`, `ErrInvalidJPEGError`, `ErrInvalidPNGError` and `ErrInvalidGIFError`.

The other errors are pointers to struct types. Match them with `errors.As`.

```go
// In both packages.
type MediaValidationError struct {
    Detail string
}

// In pkg/media.
type ErrMediaTooLarge struct {
    Size int
}

type ErrMP4MetadataTooLarge struct {
    Size uint64
}

type ErrUnsupportedBrand struct {
    Brand string
}

type ErrFragmentedMP4 struct{}
type ErrDiscontiguousMdat struct{}
type ErrExternalDataReference struct{}
type ErrMissingMdat struct{}
```

`Brand` is the major brand of the file. `ErrDiscontiguousMdat` means that the file has more than one `mdat` box. Most structural failures are a `*MediaValidationError`. `ErrMediaTooLarge` comes from the reader functions. Its `Size` is -1 when the reader itself failed.

```go
var validationErr *media.MediaValidationError
var fragmentedErr *media.ErrFragmentedMP4
switch {
case errors.As(err, &fragmentedErr):
    // The file is a fragmented MP4.
case errors.As(err, &validationErr):
    // validationErr.Detail says what is wrong.
}
```

### Lossless WebP errors

`pkg/media` also exports these types for defects in a lossless bitstream:

```go
type ErrLosslessTruncated struct{}
type ErrLosslessInvalidPrefixCode struct{}

type ErrLosslessInvalidColorCacheSize struct {
    Order uint8
}

type ErrLosslessColorCacheIndexOutOfBounds struct {
    Index uint16
    Len   uint16
}

type ErrLosslessInvalidBackRefDistance struct {
    Dist     uint32
    PixelIdx uint32
}

type ErrLosslessInvalidBackRefLength struct {
    Len      uint32
    PixelIdx uint32
    ImageLen uint32
}

type ErrLosslessInvalidCodeLengthRepetition struct {
    RepeatTimes uint8
    CurrentPos  int
    MaxSymbols  uint16
}

type ErrLosslessInvalidPredictor struct {
    Value uint8
}

type ErrLosslessDuplicateTransform struct {
    Which uint8
}

type ErrLosslessInvalidSymbolCount struct {
    Reads uint16
    Max   uint16
}

type ErrLosslessLZ77PrefixCode struct {
    Code uint16
}
```

The WebP functions return a `*MediaValidationError` that has the text of this error in `Detail`. `errors.As` does not find the `ErrLossless` types in it.

## Deprecated

These are in `pkg/media`. Use `Validate` and `ValidateReader` for MP4 and WebP, and `pkg/media/goextensions` for the image formats.

```go
func Sanitize(data []byte) (*SanitizeResult, error)
func SanitizeReader(r io.Reader) (*SanitizeResult, error)

type SanitizeResult struct {
    MediaType        MediaType
    Sanitized        []byte
    OriginalSize     int64
    MetadataStripped bool
}
```

The constants `MediaTypeJPEG`, `MediaTypePNG` and `MediaTypeGIF` of `pkg/media` are deprecated too.

For JPEG, PNG and GIF, these functions return the errors of `goextensions`. The sentinels and types of `media` do not match them.
