# Safety numbers: engineering

> **Status: NORMATIVE** · Scope: exported surface, constants and errors of `pkg/fingerprint`, and the `ServiceId` type in `pkg/protocol` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Design and boundaries are in [architecture.md](architecture.md).

## Types

| Type | Description |
|---|---|
| `Fingerprint` | holds a `Display` and a `Scannable`; created directly with `NewFingerprint` |
| `Display` | the 60-digit form; created directly with `NewDisplay` |
| `Scannable` | the QR code form, with `Version`, `LocalFingerprint` and `RemoteFingerprint` accessors |
| `FingerprintGenerator` | interface with `CreateFor` and `CreateForMultiple` |
| `NumericFingerprintGenerator` | the implementation |

## Create a fingerprint

```go
gen, err := fingerprint.NewNumericFingerprintGenerator(fingerprint.DefaultIterations)

fp, err := gen.CreateFor(
    2,                  // version in the scannable form
    localStableID,      // for example phone number bytes
    localIdentityKey,   // *identity.Key
    remoteStableID,
    remoteIdentityKey,
)
```

A party with several identity keys, for example one for each device, uses `CreateForMultiple`:

```go
fp, err := gen.CreateForMultiple(
    2,
    localStableID,
    []*identity.Key{key1, key2},
    remoteStableID,
    []*identity.Key{key3},
)
```

The keys are sorted by their serialized bytes and then concatenated, so the order of the slice does not matter. An empty key list returns a `ParsingError`.

## Compare

```go
text := fp.Display().DisplayText() // 60 digits

data, err := fp.Scannable().Serialize()                 // our QR payload
match, err := fp.Scannable().Compare(scannedData)       // their QR payload
scanned, err := fingerprint.DeserializeScannable(data)  // read a payload
```

`Compare` takes the serialized bytes of the other party. It uses `crypto/subtle.ConstantTimeCompare`. A different version returns a `*VersionMismatchError`, not `false`.

## Constants

| Constant | Value | Description |
|---|---|---|
| `DefaultIterations` | 5200 | standard SHA-512 iteration count |
| `minFingerprintLength` | 30 | bytes that the display form needs (not exported) |
| `scannableFingerprintSize` | 32 | bytes of the hash in the scannable form (not exported) |

## Errors

The errors are pointer struct types. Match them with `errors.As`.

| Error | Condition |
|---|---|
| `FingerprintTooShortError` | an input for the display form has less than 30 bytes |
| `InvalidIterationCountError` | the iteration count is 1 or less, or more than 1000000 |
| `ParsingError` | the protobuf does not decode or encode, a field is missing, or a key list is empty |
| `VersionMismatchError` | the scanned version is not ours (`Theirs`, `Ours`) |

## ServiceId

`protocol.ServiceId` identifies an account and is the usual source of the stable identifier. It has a kind and a 16-byte UUID.

| Kind | Value | Meaning |
|---|---|---|
| `ServiceIdKindACI` | `0x00` | account identity |
| `ServiceIdKindPNI` | `0x01` | phone number identity |

```go
aci := protocol.NewACI(uuid)
pni := protocol.NewPNI(uuid)
id, err := protocol.ServiceIdFromString(protocol.ServiceIdKindACI, "550e8400-e29b-41d4-a716-446655440000")
```

`ServiceIdFromString` removes every hyphen and then needs 32 hexadecimal digits, so it accepts the hyphenated form and the form without hyphens. `ServiceIdFromServiceIdString` accepts only the hyphenated form.

| Encoding | Written by | Read by |
|---|---|---|
| 17 bytes: kind, then UUID | `FixedWidthBinary()` | `ServiceIdFromFixedWidthBinary` |
| 16 bytes for an ACI, 17 bytes for a PNI | `ServiceIdBinary()` | `ServiceIdFromBinary` |
| UUID text for an ACI, `PNI:` and UUID text for a PNI | `String()` | `ServiceIdFromServiceIdString` |
| UUID text without the kind | `UUIDString()` | `ServiceIdFromString` |

`ServiceIdFromServiceIdString` is case-sensitive about the prefix. It also accepts the prefix `ACI:`, which the Rust reference implementation does not.

Both parties must encode the stable identifier in the same way, or their safety numbers differ. `FixedWidthBinary()` gives an encoding of constant length that includes the kind.
