# Message backup: engineering

> **Status: NORMATIVE** · Scope: API, formats, limits and errors of `pkg/backup` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Design and boundaries are in [architecture.md](architecture.md).

## Files

| File | Content |
|---|---|
| `key.go`, `keyaccess.go` | key derivation and access to the keys |
| `frame.go` | `FrameEncryptor`, `FrameDecryptor`, `VerifyHMAC` |
| `forward_secrecy.go` | magic number and metadata |
| `parse.go` | varint-delimited reading and writing |
| `backup.go` | `BackupReader`, validated read, `PaddedLength` |
| `purpose.go`, `validation.go` | `Purpose`, `Validator` |
| `export.go` | separate steps of an export |
| `scramble.go`, `walker.go` | `Scrambler`, `ScrambleBackup` |
| `errors.go` | error types |

## Key derivation

All steps use HKDF-SHA-256.

| Output | Input key | Salt | Info |
|---|---|---|---|
| `BackupKey`, 32 bytes | entropy pool | none | `20240801_SIGNAL_BACKUP_KEY` |
| `BackupID`, 16 bytes | `BackupKey` | none | `20241024_SIGNAL_BACKUP_ID:`, then the 16 bytes of the ACI UUID without a prefix byte |
| `MessageBackupKey`, 64 bytes, without token | `BackupKey` | none | `20241007_SIGNAL_BACKUP_ENCRYPT_MESSAGE_BACKUP:`, then the `BackupID` |
| `MessageBackupKey`, 64 bytes, with token | `BackupKey` | token | `20250708_SIGNAL_BACKUP_ENCRYPT_MESSAGE_BACKUP:`, then the `BackupID` |

The first 32 bytes of `MessageBackupKey` are the HMAC key and the last 32 bytes are the AES key.

| Function | Notes |
|---|---|
| `DeriveBackupKey(pool)` | |
| `(*BackupKey).DeriveBackupID(aci)` | another kind of `ServiceId` gives `*ErrInvalidACIKind` |
| `DeriveMessageBackupKey(bk, id, forwardSecrecyToken)` | an empty token selects the form without token |
| `NewMessageBackupKey(hmacKey, aesKey)` | from two existing keys of 32 bytes |

`BackupKey` and `MessageBackupKey` hold their bytes in `secret.Secret`. `BackupID` is an ordinary array, because it is not secret. Call `Zeroize()` on all three after use. An empty or destroyed key is refused.

## File format

Legacy:

```
IV (16) || AES-256-CBC ciphertext || HMAC-SHA-256 (32)
```

Modern:

```
"SBACKUP\x01" (8) || varint length || metadata protobuf || IV (16) || ciphertext || HMAC-SHA-256 (32)
```

In both formats the HMAC covers only `IV || ciphertext`.

`FrameEncryptor` writes the frames in these steps:

1. Write each frame with its varint length into a gzip stream, and close the stream.
2. Add zero bytes up to the bucketed length (`PadGzippedBucketed`).
3. Generate a random IV.
4. Apply PKCS#7 padding and encrypt with AES-256-CBC.
5. Compute the HMAC and write the parts.

`EncryptFrames(w, frames)` writes the legacy format. `EncryptFramesModern(w, frames, meta)` writes the modern format.

`FrameDecryptor.DecryptFrames(r)` reads the complete input into memory, detects the format, and then does the following:

1. Check the size and split off the HMAC.
2. Compare the HMAC in constant time.
3. Decrypt, and remove the PKCS#7 padding. The check always reads 16 bytes and runs in constant time.
4. Decompress the first gzip member. The zero bytes after it are ignored.
5. Read the frames.

A file that starts with `SBACKUP` and has another version byte gives `*ErrInvalidBackupMagic`.

`VerifyHMAC(key, r)` checks a file without decrypting it. It accepts only the legacy format. For a modern file, first read the magic number and the metadata.

## Metadata

| Field | Protobuf field | Requirement |
|---|---|---|
| `Pairs` | 1 | one or two |
| `Pairs[].CT` | 1 in the pair | 48 bytes: 32 for the token, 16 for the MAC |
| `Pairs[].PWSalt` | 2 in the pair | 32 bytes |
| `IV` | 2 | 12 bytes, the initialization vector for the encryption of the token |

`ValidateMetadata` checks these rules, and `NewBackupMetadata(iv, pairs)` creates valid metadata. `TestMetadata()` returns metadata for tests.

| Function | Result |
|---|---|
| `IsMagicNumber(data)` | the data starts with the magic number |
| `IsCloseToMagicNumber(data)` | the data starts with `SBACKUP` and has another version |
| `ReadMagicNumber(r)` | the first 8 bytes |
| `DetectFormat(r)` | the first 8 bytes, and whether the format is modern; it consumes these bytes, so for a legacy file put them back in front of the rest |

## Padded length

`PaddedLength(contentLength)` returns `floor(1.05^ceil(log_1.05(contentLength)))`, at least 541 and at most the largest 32-bit value.

## Limits

| Limit | Value | Error |
|---|---|---|
| Frame length and varint (`maxFrameSize`, `maxVarintValue`) | 4,294,967,295, or the largest `int` on a 32-bit platform | `*ErrVarintOverflow` |
| Encrypted file (`maxBackupSize`) | 100 GiB | `*ErrBackupTooLarge` |
| Decompressed data | 100 GiB | `*ErrDecompressedSizeExceeded` |

`VarintDelimitedReader` checks the varint first, so a frame that is too large gives `*ErrVarintOverflow` and not `*FrameTooLargeError`. It reads a frame in steps and does not allocate the declared length at once. A frame that ends too early gives `*ErrReadingDelimitedMessage` with `io.ErrUnexpectedEOF`.

The encryption has no size check. `PadGzippedBucketed` calculates with a 32-bit length, so a file is not correct if its compressed frames have more than 4,294,967,295 bytes together. The caller must keep the frames of one file below this size.

`ReadNext` returns nil without an error at the end of the input. `WriteVarintDelimited` is the opposite operation.

## BackupReader

| Function | Behaviour |
|---|---|
| `NewBackupReader(r, purpose)` | reads a decrypted stream |
| `NewEncryptedBackupReader(key, r, purpose)` | decrypts first; accepts both formats |
| `ReadNext()`, `ReadAll()` | return raw frames |
| `ValidatedReadAll(purpose)` | returns a `*ValidatedReadResult` |

`ValidatedReadResult` has `Info`, `Frames` and `FoundUnknownFields`. Call `Destroy()` after use, because `Info` has a secret key.

| Check of `ValidatedReadAll` | Error |
|---|---|
| The first frame is a valid `BackupInfo` | `*ErrInvalidBackupInfo` |
| The version is `BackupInfoVersion1` (1) | `*ErrInvalidBackupInfo` that wraps `*ErrUnsupportedBackupInfoVersion` |
| A remote backup has a media root key of 32 bytes | `*ErrPurposeMismatch` |
| Every other frame is a `Frame` message at its top level | `*ErrInvalidFrame` with `Index` |

A `FoundUnknownField` has the index of the frame, and the tag of the field in `Value`. `ValidatedReadAll` leaves `Path` empty.

## Purpose

| Value | Number | Accepted by `ParsePurpose` |
|---|---|---|
| `PurposeDeviceTransfer` | 0 | `transfer`, `device_transfer`, `device-transfer` |
| `PurposeRemoteBackup` | 1 | `backup`, `remote_backup`, `remote-backup` |

## Export helpers

| Function | Behaviour |
|---|---|
| `GzipCompress(data)` | compresses |
| `PadGzippedBucketed(data)` | adds zero bytes up to `PaddedLength`; the data must not have more than 4,294,967,295 bytes |
| `AESCBCEncryptExport(key, iv, plaintext)` | AES-256-CBC with a 32-byte key and a 16-byte IV, through `pkg/cipher` |
| `HMACChecksum(hmacKey, iv, encryptedContents)` | HMAC-SHA-256 over `iv \|\| encryptedContents` |

## Scrambling

`ScrambleBackup(frames)` takes decrypted frames, with the `BackupInfo` first, and returns scrambled frames. A frame that does not parse gives `*ErrScrambleInvalidBackup`. The walker replaces only the fields that a handler in `walker.go` recognizes. It writes every other field out unchanged: unknown field numbers, frame types without a handler, and varint or fixed-width fields without a hook. The output from a real backup must therefore still be treated as sensitive. Ad hoc calls stay unchanged. The all-zero distribution ID of "My Story" also stays.

`Scrambler` has the single replacements. It uses a XorShift-64 generator with the shifts 13, 7 and 17. `NewScrambler()` starts with seed 0, and `NewScramblerWithSeed(seed)` with another one. The output differs from the output of the Rust tool, which uses another generator.

| Data | Replacement |
|---|---|
| Phone numbers | in sequence from +15555550100; equal numbers stay equal. The phone number in a shared contact is replaced as a string |
| Service IDs, UUIDs | random version 4 UUIDs; a prefix byte is kept; the nil UUID stays |
| Usernames | `user.01`, `user.02` and so on |
| Strings | letters and digits, same length in bytes |
| Keys and other bytes | random bytes, same length |
| Content types | the major type, then `unknown`: `image/jpeg` becomes `image/unknown` |
| Message text | `https://signal.org: Why use Signal?`, cut or repeated to the same length in bytes; the placeholders of mentions stay |
| Emoji | U+274C |
| URLs | `https://signal.org`; avatars get a path on `https://cdn.signal.org` |

`CryptoRandomUUID`, `CryptoRandomizeBytes`, `CryptoRandomUint64` and `CryptoRandomUint32` use `crypto/rand`.

## Errors

The errors are typed structs. Most wrap a cause.

| Error | Condition |
|---|---|
| `*HMACMismatchError` | the HMAC is wrong; the two values are not exported, so that they do not reach a log |
| `*ErrDataTooShort`, `*ErrCiphertextNotAligned` | the file has an impossible size |
| `*ErrRemovingPadding` | the PKCS#7 padding is wrong |
| `*ErrInvalidBackupMagic` | unknown version of the format |
| `*ErrReadingMetadataLength`, `*ErrReadingMetadata`, `*ErrMetadataValidation` | the metadata in a file is wrong |
| `*ForwardSecrecyError` | `ValidateMetadata` failed |
| `*ErrInvalidKeyLength` | a key does not have 32 bytes |
| `*ErrInvalidEntropyPool` | the entropy pool is not valid |
| `*ErrUnknownPurpose` | `ParsePurpose` does not know the text |
| `*ExportError` | an export helper failed; `Op` names the step |
| `*ScramblerError` | the system random generator failed |

`Error` with `ErrorKind`, `ReadResult`, `Validator` and `ValidationError` are exported for callers. The package itself does not return them.
