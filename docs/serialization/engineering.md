# Serialization: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Schemas

| File | Syntax | Content |
|---|---|---|
| `pkg/proto/wire.proto` | proto2 | Session and group messages |
| `pkg/proto/storage.proto` | proto3 | Stored records |
| `pkg/proto/sealed_sender.proto` | proto2 | [Sealed sender](../sealed-sender/architecture.md) certificates and messages |
| `pkg/proto/service.proto` | proto2 | `Content` and `DecryptionErrorMessage` |
| `pkg/proto/fingerprint.proto` | proto2 | Fingerprints |
| `pkg/proto/pq_ratchet.proto` | proto3 | State of the post-quantum ratchet |

`pkg/serialize` uses only `wire.proto` and `storage.proto`. Other packages use the rest directly.

### Wire messages

- `SignalMessage`: `ratchet_key`, `counter`, `previous_counter`, `ciphertext`, `pq_ratchet`, `addresses`
- `PreKeySignalMessage`: `registration_id`, `pre_key_id`, `signed_pre_key_id`, `kyber_pre_key_id`, `kyber_ciphertext`, `base_key`, `identity_key`, `message`
- `SenderKeyMessage`: `distribution_uuid`, `chain_id`, `iteration`, `ciphertext`
- `SenderKeyDistributionMessage`: `distribution_uuid`, `chain_id`, `iteration`, `chain_key`, `signing_key`

[Message types](../message-types/engineering.md) shows the field numbers.

### Storage records

- `SessionStructure`: the state of a session, with chains, keys, pending pre-key state and post-quantum ratchet state
- `RecordStructure`: the current `SessionStructure` and the previous sessions
- `PreKeyRecordStructure`: `id`, `public_key`, `private_key`
- `SignedPreKeyRecordStructure`: `id`, `public_key`, `private_key`, `signature`, `timestamp`
- `IdentityKeyPairStructure`: `public_key`, `private_key`
- `SenderKeyStateStructure`: `message_version`, `chain_id`, `sender_chain_key`, `sender_signing_key`, `sender_message_keys`
- `SenderKeyRecordStructure`: repeated `sender_key_states`

`RecordStructure.previous_sessions` is `repeated bytes`. Each entry is a `SessionStructure` that is marshaled and unmarshaled by itself.

## Message encoding

The version byte is `(message_version << 4) | current_version`. The low nibble is `CurrentVersion`, or `SenderKeyCurrentVersion` for the two group types. Readers take the version from the high nibble.

| Message | Wire format | Minimum length for the initial framing check |
|---|---|---|
| `SignalMessage` | `version_byte \|\| protobuf_body \|\| mac(8)` | More than 8 bytes after the version byte |
| `PreKeySignalMessage` | `version_byte \|\| protobuf_body` | 1 byte |
| `SenderKeyMessage` | `version_byte \|\| protobuf_body \|\| signature(64)` | 65 bytes |
| `SenderKeyDistributionMessage` | `version_byte \|\| protobuf_body` | 1 byte |

Shorter input returns `*MessageDeserializeError`. Input that passes this check must still have a valid body: for example, 1 byte is not a complete `PreKeySignalMessage` or `SenderKeyDistributionMessage`, and 65 bytes are not a complete `SenderKeyMessage`. A `PreKeySignalMessage` has no MAC of its own, because the `SignalMessage` inside has one. Its Kyber fields are read if they are present.

### Required fields

A missing required field returns `*ErrInvalidProtobufEncoding`:

| Message | Field | Rule |
|---|---|---|
| `SignalMessage` | `counter` | Present |
| `PreKeySignalMessage` | `signed_pre_key_id` | Present |
| `SenderKeyMessage` | `chain_id`, `iteration` | Present |
| `SenderKeyMessage` | `distribution_uuid` | 16 bytes |
| `SenderKeyDistributionMessage` | `chain_id`, `iteration` | Present |
| `SenderKeyDistributionMessage` | `distribution_uuid` | 16 bytes |
| `SenderKeyDistributionMessage` | `chain_key` | 32 bytes |
| `SenderKeyDistributionMessage` | `signing_key` | 33 bytes |

The error does not separate a missing field from a field of the wrong length.

## Bounds

A stored collection above its limit returns `*BoundsExceededError`:

| Collection | Limit | Checked in |
|---|---|---|
| `previous_sessions` | 40 | `ProtobufSessionSerializer.Deserialize` |
| `receiver_chains` in a session | 5 | `protoToStateStructure` |
| `message_keys` in a session chain | 2000 | `protoToChainStructure` |
| `sender_key_states` in a sender key record | 5 | `ProtobufSenderKeyRecordSerializer.Deserialize` |

Each check runs after protobuf unmarshals the message and before the entries of that collection are converted.

The limits are local constants in `pkg/serialize/ProtobufSerializer.go`. They must equal the runtime limits:

| Constant | Runtime location |
|---|---|
| `archivedStatesMaxLength = 40` | `pkg/state/record/SessionRecord.go` |
| `maxReceiverChains = 5` | `pkg/state/record/SessionState.go` |
| `maxMessageKeys = 2000` | `pkg/state/record/SessionState.go` |
| `maxSenderKeyStates = 5` | `pkg/groups/state/record/SenderKeyState.go` |

## State conversion

Internal functions in `ProtobufSerializer.go` map Go structures to protobuf types:

| Functions | Go type | Protobuf type |
|---|---|---|
| `stateStructureToProto`, `protoToStateStructure` | `record.StateStructure` | `SessionStructure` |
| `chainStructureToProto`, `protoToChainStructure` | `record.ChainStructure` | `SessionStructure.Chain` |
| `senderKeyStateStructureToProto`, `protoToSenderKeyStateStructure` | `record.SenderKeyStateStructure` in `pkg/groups` | `SenderKeyStateStructure` |

They also convert the nested chains, message keys and pending pre-keys.

- **Pending pre-keys.** `pending_pre_key` maps to `record.PendingPreKeyStructure`. `pending_kyber_pre_key` is a separate protobuf field. Decoding merges it into the same Go structure, but only when `pending_pre_key` is also present.
- **Post-quantum ratchet.** `pq_ratchet_state` (field 15 of `SessionStructure`) holds the serialized SPQR state as opaque bytes. The serializer does not read them.
- **Session message keys.** `SessionStructure.Chain.MessageKey` has a `seed` (field 5). If it is set, `cipher_key`, `mac_key` and `iv` are empty. The session cipher derives them from the seed when it decrypts the message.
- **Sender message keys.** The schema holds only `iteration` and `seed`. The IV and cipher key are not stored. See [sender key groups](../sender-key-groups/engineering.md#persistence).

## Secrets

Structures hold secrets in locked memory. Encoding needs plain copies on the heap. The record serializers keep track of these copies and wipe them after marshaling. If decoding fails, they release the locked memory that was already allocated.

The returned bytes of a record contain the secrets. The caller owns them and must wipe them when they are no longer needed.

## Errors

| Type | Fields | Meaning |
|---|---|---|
| `*MessageDeserializeError` | `MessageType`, `Detail` | The input is too short |
| `*ErrInvalidProtobufEncoding` | `MessageType`, `Field` | A required field is missing or has the wrong length |
| `*BoundsExceededError` | `MessageType`, `Field`, `Max`, `Actual` | A collection is above its limit |

`FieldLengthError` (`MessageType`, `Field`, `Expected`, `Actual`) is exported, but no code returns it. Match the types with `errors.As`. Errors from protobuf itself, and errors from allocating locked memory, are returned unchanged.

Example message: `serialize: session record: previous_sessions count 50 exceeds maximum 40`

## JSON

`NewJSONSerializer` covers the same types with `encoding/json`. Its output has no version byte, so it is not compatible with other Signal implementations. It enforces neither bounds nor required fields.

## Tests

The tests are next to the code in `pkg/serialize/*_test.go`.
