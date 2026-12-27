# Message backup

> **Status: NORMATIVE** · Scope: keys, encryption and reading of message backup files · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

A message backup is a file with the messages and settings of an account. The package `pkg/backup` derives the keys from the account entropy pool, encrypts and decrypts the file, and reads its frames. It can also replace the personal content of a backup, so that the file can be used for tests.

The API, the formats and the errors are in [engineering.md](engineering.md).

## Keys

```
AccountEntropyPool
    |  HKDF-SHA-256
    v
BackupKey (32 bytes)
    |  HKDF-SHA-256 with the ACI
    v
BackupID (16 bytes)
    |  HKDF-SHA-256 of the BackupKey with the BackupID, and the forward secrecy token if any
    v
MessageBackupKey (HMAC key, AES key)
```

| Key | Purpose |
|---|---|
| `BackupKey` | the source of the other values |
| `BackupID` | identifies the backup of one account in storage |
| `MessageBackupKey` | encrypts and authenticates the file |

The entropy pool is described in [account keys](../account-keys/architecture.md). Only an ACI gives a backup ID.

## Forward secrecy

Without a forward secrecy token, everyone who learns the entropy pool can decrypt every stored backup. With a token, the entropy pool is not enough: the token is the salt of the last HKDF step, and [secure value recovery](../svr/architecture.md) protects it on enclave servers.

The file then has a header with metadata. The metadata contains the encrypted token in one or two pairs. Two pairs are the common case: one for the current key and one for its replacement. There is one pair when the service has no key yet.

## File formats

| Format | Layout |
|---|---|
| Legacy | IV, ciphertext, HMAC |
| Modern | magic number, metadata, IV, ciphertext, HMAC |

The content is a sequence of protobuf frames, each with its length in front. The frames are compressed with gzip, padded and encrypted with AES-256-CBC. HMAC-SHA-256 covers the IV and the ciphertext. In the modern format it does not cover the magic number and the metadata.

The padding after the compression rounds the size up to one of a series of sizes, each about 5 percent larger than the one before. An observer of the stored file learns only this rounded size.

Decryption detects the format. It verifies the HMAC before it decrypts.

## Reading

`BackupReader` reads the frames of a decrypted or an encrypted backup. The validated read also checks the backup information in the first frame, the rules for the purpose of the backup, and the outer form of each frame. Unknown fields are recorded and are not errors, so that a newer file stays readable.

| Purpose | Use |
|---|---|
| Device transfer | the file goes directly to a new device |
| Remote backup | the file is stored on a server |

## Scrambling

`ScrambleBackup` replaces selected known fields of a backup, such as names, phone numbers, service IDs, message text and keys, and keeps its structure. Fields it does not recognize, including fields added by a newer backup format, are copied to the output unchanged. The output from a real backup can therefore still hold personal data and must be treated as sensitive. The replacement is deterministic: the same input gives the same output. Use it to create test data. It is not a cryptographic protection.

## Trust boundaries

| Party | Trust |
|---|---|
| Storage server | Not trusted. It sees the backup ID, the metadata and the rounded size |
| Backup file | Not trusted until the HMAC is verified. The HMAC covers the IV and the ciphertext only: the magic number and the metadata of a modern backup are checked for form but are not authenticated by it. Size limits apply to the input and to the decompressed data |
| Caller | Keeps the entropy pool secret, and destroys keys and results after use |

## What it does not do

- It does not upload or download backups.
- It does not validate the content of the frames beyond their outer form. The `Validator` interface is the place for such checks, and the package has no implementation of it.
- It does not encrypt or decrypt the forward secrecy token. It only validates the form of the metadata.
- It does not encrypt attachments.
