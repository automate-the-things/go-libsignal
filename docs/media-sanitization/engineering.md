# Media sanitization: engineering

> **Status: NORMATIVE** · Scope: exported surface, format rules, limits and errors of `pkg/media` and `pkg/media/goextensions` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Design and boundaries are in [architecture.md](architecture.md).

## `pkg/media`

| Function | Purpose |
|---|---|
| `Validate(data)` | detects the type, checks an MP4 or WebP file, returns a `*ValidateResult` |
| `ValidateReader(r)` | reads at most 100 MiB, then calls `Validate` |
| `ValidateMP4(data)`, `ValidateWebP(data)` | check one format |
| `SanitizeWebP(input)` | checks a WebP file and returns only an error |
| `SanitizeMP4(input)` | returns the new MP4 metadata and the position of the media data |
| `SanitizeMP4WithCompoundedMdat(input, cumulativeMdatBoxSize)` | the same, for an `mdat` box with size 0; the caller gives the total box size, at least 8 |
| `DetectMediaType(data)` | detects the type from magic bytes |

`Validate` returns `ErrDataTooShort` for input of less than 3 bytes and `ErrUnsupportedMediaType` for anything except MP4 and WebP.

`ValidateResult` has these fields:

| Field | Content |
|---|---|
| `MediaType` | the detected format |
| `Validated` | the output data |
| `OriginalSize` | the input size in bytes |
| `MetadataStripped` | true when the MP4 `moov` box was moved; false for WebP and for an MP4 file that already has `moov` first |
| `MoovOffset`, `MdatOffset` | the box positions, MP4 only |

`Sanitize`, `SanitizeReader`, `SanitizeResult`, `MediaTypeJPEG`, `MediaTypePNG` and `MediaTypeGIF` are deprecated. `Sanitize` forwards JPEG, PNG and GIF to `goextensions.Sanitize`, and MP4 and WebP to `Validate`. New code calls `Validate` or `goextensions.Sanitize`:

```go
result, err := goextensions.Sanitize(data)
if err != nil {
    return err // unsupported format or invalid structure
}

fmt.Println(result.MediaType)        // for example "JPEG"
fmt.Println(result.MetadataStripped) // true for JPEG and PNG, false for GIF
output := result.Sanitized
```

## Type detection

| Format | Magic bytes | Bytes needed |
|---|---|---|
| JPEG | `0xFF 0xD8 0xFF` at offset 0 | 3 |
| GIF | `GIF87a` or `GIF89a` at offset 0 | 6 |
| PNG | the 8-byte PNG signature at offset 0 | 8 |
| MP4 | `ftyp` at offset 4 | 12 |
| WebP | `RIFF` at offset 0 and `WEBP` at offset 8 | 12 |

`DetectMediaType` returns `MediaTypeUnknown` when nothing matches. `MediaType` has `String()`, for example `"JPEG"`, and `MIMEType()`, for example `"image/jpeg"`.

## MP4

`SanitizeMP4` returns a `*SanitizedMetadata`:

| Field | Content |
|---|---|
| `Metadata` | the new `ftyp` and `moov` bytes, or nil when the input already has `moov` before `mdat` |
| `DataOffset`, `DataLength` | the media data in the original input |

When `Metadata` is not nil, the playable file is `Metadata` followed by `input[DataOffset : DataOffset+DataLength]`, and it holds only `ftyp`, `moov` and `mdat`. Nil `Metadata` means only that no reordering is needed: the input can still hold other top-level boxes, and `SanitizeMP4` and `SanitizeMP4WithCompoundedMdat` do not remove them. `Validate` builds the complete output itself, with only `ftyp`, `moov` and `mdat` in both cases. A caller that needs that output uses `Validate` and its `Validated` bytes.

Rules:

- The compatible brands must contain `isom`.
- Fragmented files are rejected. There must be exactly one `mdat` box. `SanitizeMP4` checks that it lies inside the input. Use `SanitizeMP4WithCompoundedMdat` only for an `mdat` box with size 0.
- Each data reference must be a `url ` entry that is marked as self-contained or has no location. `urn ` entries, external references and unknown entries are rejected.
- When `moov` moves, the chunk offsets in `stco` and `co64` are shifted. An `stco` box becomes `co64` when an offset does not fit in 32 bits. An offset below zero is rejected.
- The depth check looks for the box types in `containerBoxTypes`. It rejects such a box that it finds at nesting level 32 (`maxBoxDepth`) or deeper; a top-level box is at level 1. The check is iterative and runs before the recursive parser of `github.com/Eyevinn/mp4ff`.
- The `moov` box is limited to `maxMetadataSize`, 300 MiB.

## WebP

The checks follow `webpsan` 0.5.3:

- The file starts with `RIFF` and `WEBP`. The declared size must match the data length exactly, and is at most `maxWebPFileLen`, `0xFFFFFFFD`.
- The first chunk is `VP8 `, `VP8L` or `VP8X`. Unknown chunks are rejected, and a pad byte must be zero.
- A `VP8L` chunk has signature `0x2F` and version 0. The check of the lossless bitstream covers the transforms, the color cache sizes and the prefix codes, and also the back references and color cache indexes in the transform images and in the image that selects the prefix codes. The same check covers `ALPH` data that has the lossless flag, with the dimensions of the canvas. The code is in `pkg/media/lossless.go`.
- A `VP8X` chunk has exactly 10 bytes, with its three reserved bytes zero, and at most 2^32-1 canvas pixels.
- `ICCP`, image data, `EXIF` and `XMP ` come in this order, and each metadata chunk is present only if its flag is set.
- A still image with the alpha flag is an `ALPH` followed by `VP8 `. Without this flag it is a `VP8 ` or a `VP8L`, and an `ALPH` is rejected. The dimensions of a `VP8L` chunk must match the canvas.
- An animated image has an `ANIM` chunk of at least 6 bytes and at least one `ANMF` chunk of at least 16 bytes.

The output is a copy of the input.

## `pkg/media/goextensions`

`Sanitize(data)` detects the type and returns a `*SanitizeResult` with `MediaType`, `Sanitized`, `OriginalSize` and `MetadataStripped`. `MetadataStripped` is true for JPEG and PNG. For GIF it is false and `Sanitized` is a copy of the input.

**`SanitizeJPEG`** walks the markers after the start-of-image marker and drops these segments:

| Marker | Content |
|---|---|
| `0xE0` (APP0) | JFIF header |
| `0xE1` (APP1) | EXIF, XMP |
| `0xE2` (APP2) | ICC color profile |
| `0xED` (APP13) | IPTC, Photoshop |
| `0xFE` (COM) | comment |

At the start-of-scan marker it copies that marker and all remaining data unchanged, because scan data has no length-prefixed segments. It does the same at an end-of-image marker, and at a byte that does not start a marker.

**`SanitizePNG`** walks the chunks after the signature and drops `tEXt`, `zTXt`, `iTXt`, `eXIf`, `iCCP` and `tIME`. It keeps the critical chunks (`IHDR`, `PLTE`, `IDAT`, `IEND`) and all other chunks, and stops after `IEND`. A chunk that extends beyond the data is an error. A rest of less than 12 bytes, which is too short for a chunk, is dropped without an error.

**`ValidateGIF`** requires a `GIF87a` or `GIF89a` header and at least 13 bytes, which covers the logical screen descriptor.

## Errors

Both packages have their own `ErrUnsupportedMediaType`, `ErrDataTooShort` and `*MediaValidationError`, whose `Detail` field describes the failure.

| Error | Package | Condition |
|---|---|---|
| `ErrUnsupportedMediaType` | both | the type is unknown or not supported by the package |
| `ErrDataTooShort` | both | the input is shorter than 3 bytes |
| `*MediaValidationError` | both | the structure is invalid; `Detail` gives the reason |
| `ErrInvalidWebP` | `media` | the input is shorter than the 12-byte WebP header |
| `ErrInvalidJPEG`, `ErrInvalidPNG` | `goextensions` | the signature is missing |
| `ErrInvalidGIF` | `goextensions` | the input is shorter than 6 bytes |
| `*ErrMediaTooLarge` | `media` | a reader function got more than 100 MiB, or the read failed; `Size` is -1 for a failed read |
| `*ErrFragmentedMP4` | `media` | the MP4 file is fragmented |
| `*ErrDiscontiguousMdat` | `media` | the file has more than one `mdat` box |
| `*ErrExternalDataReference` | `media` | the MP4 file refers to external data |
| `*ErrUnsupportedBrand` | `media` | `isom` is not a compatible brand; `Brand` holds the major brand of the file |
| `*ErrMissingMdat` | `media` | the MP4 file has no media data |
| `*ErrMP4MetadataTooLarge` | `media` | the `moov` box exceeds 300 MiB; `Size` holds its size |

An invalid lossless bitstream also returns a `*MediaValidationError`. Its `Detail` has the text of the internal error, for example of `ErrLosslessTruncated`; `errors.As` does not find the `ErrLossless` types. No function returns `ErrInvalidMP4`.

## Tests

`pkg/media/webpsan_conformance_test.go`, `pkg/media/lossless_parity_test.go`, `pkg/media/conformance_test.go` and `pkg/media/chunk_offset_conformance_test.go` are Go tests with fixed or built inputs and expected results. Many cases are ports of the `webpsan` tests and of the Java tests of libsignal. The tests do not run the Rust reference implementation.
