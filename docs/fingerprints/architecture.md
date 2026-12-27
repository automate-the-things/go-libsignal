# Safety numbers

> **Status: NORMATIVE** · Scope: the numeric and scannable fingerprints of two identities · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

A safety number lets two users confirm that nobody sits between them. Each device computes it from both identity keys and both stable identifiers. The users compare 60 digits by eye or voice, or one scans the QR code of the other. The API is in [api.md](api.md), and the errors are in [engineering.md](engineering.md#errors).

## Two forms of one fingerprint

| Form | Content | Use |
|---|---|---|
| `Display` | 60 digits | compared by people |
| `Scannable` | a protobuf payload for a QR code | compared by a device |

Both forms come from the same hash for each party.

## Hash

```
iteration 0: SHA-512(version_bytes || key_bytes || stable_id || key_bytes)
iteration i: SHA-512(previous_hash || key_bytes)
```

`version_bytes` is always `0x00 0x00`. It is not the version that the caller passes, which appears only in the scannable form. Many iterations make a search for a colliding key expensive.

The hash has 64 bytes. The display form uses the first 30 bytes, and the scannable form uses the first 32.

## Display form

Six chunks of 5 bytes are read as big-endian integers, reduced modulo 100000, and written as 5 digits with leading zeros. This gives 30 digits for each party. The two strings are joined in lexicographic order, so both devices show the same 60 digits.

## Scannable form

The payload is a `CombinedFingerprints` protobuf message:

| Field | Type |
|---|---|
| `version` | uint32 |
| `local_fingerprint` | `LogicalFingerprint` with 32 bytes of content |
| `remote_fingerprint` | `LogicalFingerprint` with 32 bytes of content |

A scan matches when the scanned local fingerprint equals our remote fingerprint, and the scanned remote fingerprint equals our local one. The comparison runs in constant time.

## What it does not do

- It does not store whether a user has verified a contact.
- It does not render or read QR codes.
- It covers the identity keys that the caller supplies. [Key transparency](../key-transparency/architecture.md) is the automatic check against a public log.
