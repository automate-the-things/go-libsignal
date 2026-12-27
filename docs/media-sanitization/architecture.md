# Media sanitization

> **Status: NORMATIVE** · Scope: validation and metadata removal for media files · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

A media file from another person can be malformed on purpose, and a media file that a user sends can carry metadata. This feature checks the structure of a file before a decoder sees it, and removes metadata where the format allows it. The exported surface, the exact rules and the errors are in [engineering.md](engineering.md).

## Two packages

| Package | Formats | Relation to Rust libsignal |
|---|---|---|
| `pkg/media` | MP4, WebP | ports the `mp4san` and `webpsan` behaviour |
| `pkg/media/goextensions` | JPEG, PNG, GIF | Go only; Rust libsignal has no counterpart |

`pkg/media` still accepts JPEG, PNG and GIF through `Sanitize`, which is deprecated and forwards to `goextensions`.

## What each format gets

| Format | Check | Output |
|---|---|---|
| MP4 | box structure, brands, sample offsets, data references | `ftyp`, `moov` and `mdat` only, with `moov` first |
| WebP | full container rules, and the lossless bitstream | a copy of the input |
| JPEG | marker structure up to the first scan | the image without the listed metadata segments |
| PNG | chunk structure | the image without the listed metadata chunks |
| GIF | header and minimum length | a copy of the input |

The MP4 output is ready for streaming: a player can read the index in `moov` before the media data. Moving `moov` changes the position of the media data, so the sanitizer rewrites the sample offsets.

## Limits

- Everything runs in memory. The reader functions of `pkg/media` stop at 100 MiB.
- MP4 container nesting is limited to 32 levels. The check runs before the recursive MP4 parser, so a deeply nested file cannot exhaust the stack. The Rust reference implementation has no explicit limit.
- Fragmented MP4 files, and MP4 files whose media data is in several separate places, are rejected.

## What it does not do

- It decodes no pixels, audio or video.
- It does not remove metadata from WebP and GIF files, or metadata inside the kept MP4 boxes.
- The JPEG and PNG sanitizers remove a fixed list of segments and chunks. Other data passes through unchanged, which includes everything after the first JPEG scan starts. A deployment that must remove all metadata needs a specialized library for these formats.
