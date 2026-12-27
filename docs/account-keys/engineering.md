# Account keys: engineering

> **Status: NORMATIVE** · Scope: exported surface, parameters, HKDF labels and errors of `pkg/accountkeys` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Design and boundaries are in [architecture.md](architecture.md).

## Account entropy pool

`AccountEntropyPool` is a string of 64 characters from `[0-9a-z]` (`EntropyPoolLength`).

`GenerateAccountEntropyPool` reads random bytes into a guarded buffer. It accepts a byte below 252 (36 * 7) and rejects the others, which avoids modulo bias. The characters are assembled in an ordinary buffer that is zeroized after the string is made.

`Validate` checks for exactly 64 runes, each in `[0-9a-z]`. The key derivations validate the pool first.

| Method or function | Output | HKDF-SHA256 info label |
|---|---|---|
| `DeriveSVRKey()` | 32 bytes | `20240801_SIGNAL_SVR_MASTER_KEY` |
| `DeriveBackupKey()` | 32 bytes | `20240801_SIGNAL_BACKUP_KEY` |
| `DeriveBackupKeyFromEntropyPool(pool)` | `BackupKey` | `20240801_SIGNAL_BACKUP_KEY` |

These derivations use no salt. The first two return a `*secret.Secret` that the caller destroys.

The internal `hkdfExpandInto` panics on failure. HKDF-SHA256 supports up to 8160 bytes of output, and every caller requests 64 bytes or fewer.

## PIN hashing

### Remote secret: Argon2id

`HashPin(pin, salt)` returns a `PinHash`.

| Parameter | Value |
|---|---|
| Time cost | 32 iterations |
| Memory | 16384 KiB (16 MiB) |
| Parallelism | 1 |
| Salt length | 32 bytes |
| Output length | 64 bytes |

| `PinHash` field | Output bytes | Use |
|---|---|---|
| `EncryptionKey` | 0 to 31 | local encryption |
| `AccessKey` | 32 to 63 | authentication to SVR |

Both fields are `*secret.Secret`. The Argon2id output moves into guarded memory at once, and the ordinary copy is zeroized. `PinHash.Zeroize()` destroys both keys.

`VerifyPin(pin, salt, expectedAccessKey)` hashes the PIN again and compares the access key in constant time.

### Screen lock: Argon2i

`LocalPinHash(pin)` returns a PHC string: `$argon2i$v=19$m=512,t=64,p=1$<salt>$<hash>`. Salt and hash are base64 without padding.

| Parameter | Value |
|---|---|
| Time cost | 64 iterations |
| Memory | 512 KiB |
| Parallelism | 1 |
| Salt length | 16 random bytes |
| Output length | 32 bytes |

`VerifyLocalPinHash` takes the salt and the hash from the string, derives the hash again and compares in constant time. It always uses the parameters above. It does not read the version and cost values in the string.

### PIN normalization

1. Remove leading and trailing whitespace.
2. If every remaining character is a Unicode decimal digit, replace each one with its ASCII digit. For example, the Arabic-Indic digits U+0660 to U+0669 become `0` to `9`. A PIN that contains any other character skips this step. The digits U+1D7D8 to U+1D7FF (mathematical) and U+116DA to U+116E3 (Myanmar) are an exception: the code replaces them with other characters, not with `0` to `9`. Convert them to ASCII digits before the call.
3. Apply NFKD normalization.

Except for these digits, this follows the steps of the Rust reference implementation.

### Salt

`MakeSalt(username, groupID)` returns a 32-byte salt: HKDF-SHA256 with the username as input key material, the group ID as an 8-byte big-endian salt, and empty info.

## Backup key

`BackupKey` holds 32 bytes in guarded memory. `NewBackupKey` wraps existing bytes and panics if guarded memory cannot be allocated. `Zeroize()` destroys the key. The derivation methods return `*ErrInvalidBackupKey` for a zero-value `BackupKey`, and `secret.ErrSecretDestroyed` for a destroyed key. `DeriveForwardSecrecyEncryptionKey` wraps both in `*ErrSecuringSecret`.

| Method | Output | HKDF info label |
|---|---|---|
| `DeriveBackupId(aci)` | 16 bytes | `20241024_SIGNAL_BACKUP_ID:` then the ACI |
| `DeriveECKey(aci)` | 32 bytes | `20241024_SIGNAL_BACKUP_ID_KEYPAIR:` then the ACI |
| `DeriveLocalBackupMetadataKey()` | 32 bytes | `20241011_SIGNAL_LOCAL_BACKUP_METADATA_KEY` |
| `DeriveMediaId(mediaName)` | 15 bytes | `20241007_SIGNAL_BACKUP_MEDIA_ID:` then the media name |
| `DeriveMediaEncryptionKeyData(mediaId)` | 64 bytes | `20241007_SIGNAL_BACKUP_ENCRYPT_MEDIA:` then the media ID |
| `DeriveThumbnailTransitEncryptionKeyData(mediaId)` | 64 bytes | `20241030_SIGNAL_BACKUP_ENCRYPT_THUMBNAIL:` then the media ID |
| `DeriveForwardSecrecyPassword(salt)` | 32 bytes | `Signal Message Backup 20250627:SVR PIN` |
| `DeriveForwardSecrecyEncryptionKey(salt)` | 2 x 32 bytes | `Signal Message Backup 20250627:BackupForwardSecrecyToken Encryption Key` |

The ACI is the 16 raw UUID bytes. `DeriveBackupId` checks that length; `DeriveECKey` does not. The caller destroys every returned `*secret.Secret`.

The 64 bytes of a media key or a thumbnail key are an HMAC key (bytes 0 to 31) and an AES-CBC key (bytes 32 to 63).

## Backup forward secrecy

| Type | Content |
|---|---|
| `BackupForwardSecrecyPassword` | 32 bytes that protect the token in secure value recovery |
| `BackupForwardSecrecyEncryptionKey` | `CipherKey` (32-byte AES key) and `HMACKey` (32 bytes), both in guarded memory |
| `BackupForwardSecrecyToken` | 32 bytes (`BackupForwardSecrecyTokenLength`), in an ordinary array |

The caller supplies the salt for the password and for the encryption key. The 64-byte HKDF output of the encryption key is allocated in guarded memory, split, and destroyed.

The token is the HKDF salt for the message backup key in the modern backup format. `NewBackupForwardSecrecyToken` creates one from bytes.

On the server side, [secure value recovery](../svr/architecture.md) protects the token with enclave servers. That protection does not cover the local `BackupForwardSecrecyToken` value, which is an ordinary `[32]byte`, not guarded memory. `NewBackupForwardSecrecyToken` copies the caller's array, and `Bytes()` returns a new copy. `Zeroize()` wipes only the value it is called on. The caller must wipe the token and every copy, including the source array and each result of `Bytes()`, for example with `crypto.ZeroizeArray32`.

## Errors

These are struct types. Match them with `errors.As`.

| Error | Condition |
|---|---|
| `ErrEntropyPoolLength` | the pool does not have 64 characters (`Expected`, `Got`) |
| `ErrEntropyPoolInvalidChar` | a character is outside `[0-9a-z]` (`Position`) |
| `ErrEmptyPIN` | the PIN is empty after normalization |
| `ErrInvalidSaltLength` | the salt does not have 32 bytes |
| `ErrInvalidPHCString` | the local hash does not parse; wraps `ErrPHCInvalidFormat`, `ErrPHCInvalidSaltEncoding` or `ErrPHCInvalidHashEncoding` |
| `ErrInvalidACILength` | the ACI does not have 16 bytes |
| `ErrInvalidBackupKey` | the backup key is a zero value (`Expected`, `Got`) |
| `ErrGeneratingRandomEntropy`, `ErrGeneratingSalt` | the random source or the guarded memory failed |
| `ErrSecuringSecret` | guarded memory failed (`Operation`, `Err`) |
