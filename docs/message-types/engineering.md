# Message types: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The constructors and methods are in [api.md](api.md). The field rules of the protobuf serializer are in [serialization](../serialization/engineering.md).

## Versions

Defined in `pkg/protocol/CiphertextMessage.go`:

| Constant | Value | Meaning |
|---|---|---|
| `UnsupportedVersion` | 1 | Rejected on all paths that check the version |
| `PreKyberVersion` | 3 | Lowest accepted version, without Kyber |
| `CurrentVersion` | 4 | PQXDH version, with Kyber key exchange |
| `SenderKeyCurrentVersion` | 3 | Version of group messages |

Accepted versions:

- `SignalMessage` and `PreKeySignalMessage`: 3 and 4.
- `SenderKeyMessage` and `SenderKeyDistributionMessage`: 3 only.

A lower version returns `ErrLegacyVersion`. A higher version returns `ErrUnrecognizedVersion`, except that a received `PreKeySignalMessage` above version 3 without Kyber fields returns `ErrMissingKyberPayload` first.

All `New...FromBytes` constructors of these types check the version. Some of the others do too:

| Constructor | Checks the version |
|---|---|
| `NewSignalMessage`, `NewSignalMessageFromStruct` | No |
| `NewPreKeySignalMessage`, `NewPreKeySignalMessageWithKyber`, `NewPreKeySignalMessageFromStruct` | Yes |
| `NewSenderKeyMessage`, `NewSenderKeyMessageWithVersion` | No |
| `NewSenderKeyMessageFromStruct` | Yes |
| `NewSenderKeyDistributionMessage`, `NewSenderKeyDistributionMessageFromSecret` | No |
| `NewSenderKeyDistributionMessageFromStruct` | Yes |

## Message types

Defined in `pkg/protocol/CiphertextMessage.go`:

| Constant | Value | Type |
|---|---|---|
| `WHISPER_TYPE` | 2 | `SignalMessage` |
| `PREKEY_TYPE` | 3 | `PreKeySignalMessage` |
| `SENDERKEY_DISTRIBUTION_TYPE` | 5 | `SenderKeyDistributionMessage` |
| `SENDERKEY_TYPE` | 7 | `SenderKeyMessage` |
| `PLAINTEXT_TYPE` | 8 | `PlaintextContent` |

`SENDERKEY_DISTRIBUTION_TYPE` exists only inside this library. It is never sent, and the Rust enum does not have it.

## Version byte

`SignalMessage`, `PreKeySignalMessage`, `SenderKeyMessage` and `SenderKeyDistributionMessage` start with one version byte:

```
version_byte = (message_version << 4) | current_version
```

The high nibble is the version of the message. The low nibble is `CurrentVersion`, or `SenderKeyCurrentVersion` for the two group types. A reader takes the version from `serialized[0] >> 4`.

`PlaintextContent` does not use this encoding. Its first byte is the constant `0xC0`. `DecryptionErrorMessage` has no first byte of its own.

## SignalMessage

File: `pkg/protocol/SignalMessage.go`

```
[version_byte] [protobuf_body] [mac: 8 bytes]
```

```protobuf
message SignalMessage {
  optional bytes  ratchet_key      = 1;
  optional uint32 counter          = 2;
  optional uint32 previous_counter = 3;
  optional bytes  ciphertext       = 4;
  optional bytes  pq_ratchet       = 5;
  optional bytes  addresses        = 6;
}
```

- `pq_ratchet` carries the message of the SPQR post-quantum ratchet. It is absent when SPQR is not active.
- `addresses` binds the message to its sender and recipient. It is absent when an address is missing, is not a Service ID, or has a device ID outside 1 to 127.
- `ratchet_key` and `ciphertext` are required. Without them the constructor returns `ErrIncompleteMessage`.

### MAC

The MAC is HMAC-SHA256, truncated to 8 bytes (`macLength`), over:

```
sender_identity_public_key || receiver_identity_public_key || version_byte || protobuf_body
```

It covers both identity keys for every message version. The MAC key must be 32 bytes, else `ErrInvalidMacKeyLength` is returned.

For a message in the protobuf format, `VerifyMac` computes the MAC over the bytes that were received, not over a new encoding. A message from the JSON serializer is encoded again without its MAC. It compares with `hmac.Equal`, which takes constant time. A mismatch returns `ErrBadMac`.

### Address binding

`SerializeAddresses(sender, recipient)` returns 36 bytes:

```
[sender ServiceId: 17] [sender device: 1] [recipient ServiceId: 17] [recipient device: 1]
```

It returns nil unless both names are Service ID strings and both device IDs are from 1 to 127.

`VerifyMacWithAddresses` checks the MAC, then the addresses. It accepts a message without the field, so binding applies only when the sender includes it. If the field is present and differs from the local addresses, or `SerializeAddresses` returns nil for the local addresses, it returns `ErrAddressMismatch`. The comparison takes constant time.

## PreKeySignalMessage

File: `pkg/protocol/PreKeySignalMessage.go`

```
[version_byte] [protobuf_body]
```

There is no MAC at the end. The `SignalMessage` inside has its own.

```protobuf
message PreKeySignalMessage {
  optional uint32 registration_id   = 5;
  optional uint32 pre_key_id        = 1;
  optional uint32 signed_pre_key_id = 6;
  optional uint32 kyber_pre_key_id  = 7;
  optional bytes  kyber_ciphertext  = 8;
  optional bytes  base_key          = 2;
  optional bytes  identity_key      = 3;
  optional bytes  message           = 4;
}
```

The base key, identity key and message are required.

### Kyber fields

- A received message with version 4 must have both `kyber_pre_key_id` and `kyber_ciphertext`. Otherwise `NewPreKeySignalMessageFromBytes` returns `ErrMissingKyberPayload`.
- On every path, the two fields must both be present or both be absent. Otherwise the constructor returns `ErrIncompleteMessage`.

### Structure

```go
type PreKeySignalMessageStructure struct {
    RegistrationID  uint32
    PreKeyID        *optional.Uint32 // one-time pre-key, may be nil or empty
    SignedPreKeyID  uint32
    BaseKey         []byte           // ephemeral base key of the sender
    IdentityKey     []byte           // public identity key of the sender
    Message         []byte           // serialized SignalMessage
    Version         int
    KyberPreKeyID   *optional.Uint32 // PQXDH Kyber pre-key ID
    KyberCiphertext []byte           // PQXDH Kyber ciphertext
}
```

## SenderKeyMessage

File: `pkg/protocol/SenderKeyMessage.go`

```
[version_byte] [protobuf_body] [signature: 64 bytes]
```

```protobuf
message SenderKeyMessage {
  optional bytes  distribution_uuid = 1;
  optional uint32 chain_id          = 2;
  optional uint32 iteration         = 3;
  optional bytes  ciphertext        = 4;
}
```

The signature is an XEdDSA signature over the version byte and the body. Its length is `SenderKeySignatureLength` (64).

`Serialize()` returns the message without the signature, for signing and verification. For a received message in the protobuf format it returns the received bytes. `SignedSerialize()` adds the signature. Use it to send the message.

## SenderKeyDistributionMessage

File: `pkg/protocol/SenderKeyDistributionMessage.go`

```
[version_byte] [protobuf_body]
```

```protobuf
message SenderKeyDistributionMessage {
  optional bytes  distribution_uuid = 1;
  optional uint32 chain_id          = 2;
  optional uint32 iteration         = 3;
  optional bytes  chain_key         = 4;
  optional bytes  signing_key       = 5;
}
```

The constructors that read bytes or a structure check the key lengths:

- `chain_key` must be 32 bytes.
- `signing_key` must be 33 bytes: the type prefix `0x05` and 32 key bytes.

The message keeps its chain key in locked memory. `Release()` frees it and can be called more than once. After that, `ChainKey()` returns nil and `Serialize()` returns an error.

## DecryptionErrorMessage

File: `pkg/protocol/DecryptionErrorMessage.go`

It is plain protobuf, defined in `pkg/proto/service.proto`, with no version byte. It holds the ratchet key of the message that failed (optional), its timestamp and the device ID of its sender. The Go value also keeps its serialized bytes.

`DecryptionErrorMessageForOriginal` builds one from the message that failed:

| Original type | Result |
|---|---|
| `WHISPER_TYPE`, `PREKEY_TYPE` | Includes the ratchet key of the `SignalMessage` |
| `SENDERKEY_TYPE` | No ratchet key |
| `PLAINTEXT_TYPE` | `ErrInvalidArgumentPlaintext` |
| Any other | `ErrIncompleteMessage` |

`DeserializeDecryptionErrorMessage` returns `*EmptyMessageError` for empty input.

`ExtractDecryptionErrorMessageFromSerializedContent` takes the body of a `PlaintextContent`. The body must end with the padding byte `0x80`.

## PlaintextContent

File: `pkg/protocol/PlaintextContent.go`

It carries content that is not encrypted, such as a `DecryptionErrorMessage`.

```
[0xC0] [body] [0x80]
```

`NewPlaintextContentFromBytes` returns `*ContentTooShortError` for empty input, and `ErrUnrecognizedVersion` when the first byte is not `0xC0`. It does not check the last byte. `Body()` returns everything after the first byte, with the padding byte.

`PlaintextContentFromDEM` wraps a `DecryptionErrorMessage` in a `Content` message.

## ServiceId

File: `pkg/protocol/ServiceId.go`

A `ServiceId` identifies a Signal user. It has a kind and a 16-byte UUID.

| Kind | Byte | Meaning |
|---|---|---|
| `ServiceIdKindACI` | `0x00` | Account identity |
| `ServiceIdKindPNI` | `0x01` | Phone number identity |

| Form | ACI | PNI | Write | Read |
|---|---|---|---|---|
| Service ID string | `<uuid>` | `PNI:<uuid>` | `String()` | `ServiceIdFromServiceIdString` |
| UUID string | `<uuid>` | `<uuid>` | `UUIDString()` | `ServiceIdFromString` |
| Fixed-width binary | 17 bytes, kind first | 17 bytes, kind first | `FixedWidthBinary()` | `ServiceIdFromFixedWidthBinary` |
| Variable-width binary | 16 bytes, no kind | 17 bytes, kind first | `ServiceIdBinary()` | `ServiceIdFromBinary` |

- `ServiceIdFromServiceIdString` also accepts the prefix `ACI:`. Prefixes are case-sensitive, and the UUID must have hyphens.
- `ServiceIdFromString(kind, uuidStr)` accepts a UUID with hyphens or 32 plain hex characters.
- `ServiceIdFromBinary` rejects a 17-byte ACI.
- Both binary readers reject an unknown kind byte with `*ServiceIdParseError`.

## Addresses and small types

- `SignalAddress` is a name and a device ID. `String()` returns `name~deviceID`, with `ADDRESS_SEPARATOR` between them. `NewSignalAddress` does not check the device ID. `NewSignalAddressStrict` returns `ErrInvalidDeviceID` outside 1 to 127.
- `IsCanonicalServiceIdAddress` reports whether the name of an address is a Service ID string.
- `SenderKeyName` is a group ID and the address of a sender.
- `KyberPayload` is a Kyber pre-key ID and a ciphertext. The constructor copies the ciphertext.
- `Timestamp` is a time in milliseconds since the Unix epoch. `SubMillis` stops at 0, and `TimestampFromTime` returns 0 for a time before the epoch. `AddMillis` does not check for overflow.

## Errors

The sentinels of type `*protocol.Error` match by kind with `errors.Is`:

| Sentinel | Condition |
|---|---|
| `ErrLegacyVersion` | Version below the accepted range |
| `ErrUnrecognizedVersion` | Version above the accepted range, or a wrong first byte of `PlaintextContent` |
| `ErrIncompleteMessage` | A required field is missing, only one Kyber field is present, or the original message type is unknown |
| `ErrMissingKyberPayload` | A received `PreKeySignalMessage` above version 3 lacks one or both Kyber fields |
| `ErrBadMac` | The MAC does not match |
| `ErrInvalidMacKeyLength` | The MAC key is not 32 bytes |
| `ErrInvalidKeyLength` | A key in a `SenderKeyDistributionMessageStructure` has the wrong length |
| `ErrInvalidContentProto` | The body is not a padded `Content` protobuf |
| `ErrMissingDecryptionErrorMessage` | The `Content` has no decryption error message |
| `ErrDecryptionErrorMessageDeserialize` | The decryption error message in the `Content` does not parse |
| `ErrAddressMismatch` | The addresses in the message differ from the local ones |
| `ErrInvalidArgumentPlaintext` | The original message was a `PlaintextContent` |

`ErrMessageTooShort` is exported, but no code returns it. The serializer returns its own `MessageDeserializeError` for short input.

Other types:

- `*ServiceIdParseError`: a Service ID does not parse. `ErrInvalidServiceIdLength` and `ErrInvalidServiceIdString` are values of this type.
- `*DeviceIDError`: a device ID is out of range. It matches `ErrInvalidDeviceID`.
- `*EmptyMessageError`: the input is empty.
- `*ContentTooShortError`: the content is too short to parse.

## Tests

The tests are next to the code in `pkg/protocol/*_test.go`.
