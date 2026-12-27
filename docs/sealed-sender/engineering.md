# Sealed sender: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md). All signatures are XEdDSA signatures of 64 bytes.

## Server certificate

A `ServerCertificate` holds:

- `keyID` (`uint32`): which server key it is.
- `key`: the public key of the server.
- `certificate`: the signed protobuf bytes.
- `signature`: the signature by the trust root.

`Validate(trustRoot)` checks that:

1. The key ID is not in `revokedServerCertificateKeyIDs`. The list holds one test ID, `0xDEADC357`.
2. The signature is valid for the trust root.

A revoked ID, a signature of the wrong length or an invalid signature returns `(false, nil)`, not an error. This matches the Rust reference.

## Sender certificate

A `SenderCertificate` holds:

- `senderUUID` (`string`): the UUID of the sender. The wire form is a string or 16 bytes.
- `senderE164` (`*string`): the phone number, optional.
- `key`: the public identity key of the sender.
- `senderDevice` (`uint32`): the device ID. `DeserializeSenderCertificate` returns `ErrInvalidDeviceID` for 0, like `NonZeroU8` in the Rust reference. `NewSenderCertificate` does not check it.
- `expiration` (`uint64`): milliseconds since the Unix epoch.
- `signer`: an embedded server certificate, or the key ID of a known one. `Signer()` resolves it.

`Validate(trustRoot, validationTime)` checks that:

1. The server certificate is valid for the trust root.
2. The signature is valid for the key of the server certificate.
3. `validationTime` is not later than `expiration`.

`ValidateWithTrustRoots` accepts several trust roots. It tries all of them, so the time taken does not show which one matched. With no roots it returns false. An unknown key ID returns `ErrUnknownServerCertificateID`. A failed check returns `(false, nil)`.

## Known server certificates

`knownServerCertificateData` in `pkg/sealed/known_server_certificates.go` has three entries:

| Key ID | Environment |
|---|---|
| `2` | Staging |
| `3` | Production |
| `0x7357C357` | Test. Never used in production |

Each entry holds the trust root public key (33 bytes, with the type prefix `0x05`) and the serialized `ServerCertificate`. The keys and certificates are parsed once, on first use, and cached for the life of the process. `lookupKnownServerCertificate(id)` returns the certificate only. The caller's trust root still decides whether it is valid.

## USMC

An `UnidentifiedSenderMessageContent` holds:

- `msgType` (`uint32`): the type of the inner message.

  | Value | Protobuf name | `SealedSenderDecrypt` |
  |---|---|---|
  | 1 | `PREKEY_MESSAGE` | Accepted |
  | 2 | `MESSAGE` | Accepted |
  | 7 | `SENDERKEY_MESSAGE` | `ErrUnsupportedMessageType` |
  | 8 | `PLAINTEXT_CONTENT` | `ErrUnsupportedMessageType` |

  `SealedSenderDecryptToUSMC` returns all four. `DeserializeUnidentifiedSenderMessageContent` returns `ErrUnknownUSMCType` for any other value, and reads a missing type as 1. The value of `PREKEY_MESSAGE` differs from the [message type constant](../message-types/engineering.md#message-types) `PREKEY_TYPE`, which is 3. The other values are the same.
- `sender`: the sender certificate. It is required.
- `contents`: the bytes of the inner message.
- `contentHint`: how to show a decryption error.
- `groupID`: the group identifier, optional.

| Content hint | Value | Meaning |
|---|---|---|
| `ContentHintDefault` | 0 | The sender will not send again. Show the error now |
| `ContentHintResendable` | 1 | The sender will try to send again. Delay the error |
| `ContentHintImplicit` | 2 | Show no error |

An unknown hint is kept as it is. `IsKnown()` reports it, and `Raw()` returns its value. The default hint is not written to the wire.

## Version 1

The version byte is `SealedSenderV1Version` (`0x11`). The rest is an `UnidentifiedSenderMessage` protobuf with `ephemeralPublic`, `encryptedStatic` and `encryptedMessage`.

### Key derivation

Each HKDF-SHA256 call returns 96 bytes (`hkdfOutputLen`): `chain_key`, `cipher_key` and `mac_key`, of 32 bytes each. The info is empty. The context goes into the salt, which starts with the constant `v1SaltPrefix` (`"UnidentifiedDelivery"`) in the first call.

### Encrypt

`SealedSenderEncryptFromUSMC`:

1. Generates an ephemeral X25519 key pair `E`.
2. Computes `shared1 = DH(E.private, recipient.identity_public)`. It derives `keys1` with the salt `"UnidentifiedDelivery" || recipient_public || E.public`.
3. Encrypts the sender's public identity key (33 bytes) with AES-256-CTR and `cipher_key1`. It appends a MAC with `mac_key1`.
4. Computes `shared2 = DH(sender.identity_private, recipient.identity_public)`. It derives `keys2` with the salt `chain_key1 || encryptedStatic`, where `encryptedStatic` includes its MAC.
5. Encrypts the serialized USMC with AES-256-CTR and `cipher_key2`. It appends a MAC with `mac_key2`.
6. Writes the version byte and the protobuf.

Each MAC is HMAC-SHA256, truncated to 10 bytes (`macTruncateLen`).

`SealedSenderEncrypt` does the whole flow. It encrypts the plaintext with the session cipher, wraps the result in a USMC with the default hint and no group ID, and calls `SealedSenderEncryptFromUSMC`.

### Decrypt

1. Computes `shared1 = DH(our.identity_private, E.public)` and derives `keys1`.
2. Verifies the MAC of `encryptedStatic` in constant time, and decrypts the sender's public identity key.
3. Computes `shared2` from that key and derives `keys2`.
4. Verifies the MAC of `encryptedMessage` in constant time, and decrypts the USMC.
5. Compares the decrypted identity key with the key in the sender certificate, in constant time. A difference returns `ErrSenderKeyMismatch`. This stops a sender from putting another sender's certificate in the message.

## Version 2

| Constant | Value | Recipient address |
|---|---|---|
| `SealedSenderV2VersionUUID` | `0x22` | 16-byte UUID, read as an ACI |
| `SealedSenderV2VersionServiceId` | `0x23` | 17-byte fixed-width Service ID |

`SealedSenderMultiRecipientEncrypt` always writes `0x23`.

HKDF-SHA256 uses no salt in v2. The info strings separate the uses:

| Constant | Value | Derives |
|---|---|---|
| `v2HKDFRInfo` | `"Sealed Sender v2: r (2023-08)"` | The ephemeral private key `r` from `M` |
| `v2HKDFKInfo` | `"Sealed Sender v2: K"` | The payload key `K` from `M` |
| `v2HKDFDHInfo` | `"Sealed Sender v2: DH"` | The key that masks `M` for one recipient |
| `v2HKDFDHSenderInfo` | `"Sealed Sender v2: DH-sender"` | The authentication tag of the sender |

### Encrypt

1. Generates 32 random bytes `M`.
2. Derives `r` and `K` from `M`, 32 bytes each.
3. Clamps `r` as an X25519 private key and computes the ephemeral public key `E`.
4. Encrypts the serialized USMC with AES-256-GCM-SIV, key `K`, a nonce of 12 zero bytes and no additional data. `K` is new for each message, so the nonce does not repeat for a key.
5. Groups the destinations by Service ID, and skips excluded ones. The names must be Service ID strings, ACI or PNI. For each recipient, in which all public keys are serialized as 33 bytes:

   ```
   shared    = DH(E.private, recipient.identity_public)
   dhKey     = HKDF(shared || E.public || recipient.public, info = v2HKDFDHInfo, 32 bytes)
   C_i       = dhKey XOR M

   sender_dh = DH(our.identity_private, recipient.identity_public)
   AT_i      = HKDF(sender_dh || E.public || C_i || our.public || recipient.public,
                    info = v2HKDFDHSenderInfo, 16 bytes)
   ```

6. Writes the sent format.

The recipient's identity key comes from the session of its first destination.

### Sent format

```
version (1 byte)
recipient_count (varint, includes excluded recipients)
for each recipient:
    service_id (17 bytes for 0x23, 16 bytes for 0x22)
    for each device:
        device_id (1 byte)
        registration_id (2 bytes, big-endian)
            bit 15 (0x8000): another device follows
            bits 0 to 13 (0x3FFF): registration ID
    C_i (32 bytes)
    AT_i (16 bytes)
for each excluded recipient:
    service_id
    device_id = 0 (1 byte)
ephemeral_public (32 bytes)
encrypted_payload (the remaining bytes)
```

A first `device_id` of 0 marks an excluded recipient. No registration ID, `C_i` or `AT_i` follows it. The encoder writes the excluded recipients last.

- A device ID above 255 returns `ErrDeviceIDOverflow`.
- A registration ID above 14 bits returns `ErrInvalidRegistrationID`.

The parser:

- Merges the device lists if an active recipient occurs more than once, and keeps the key material of the first entry.
- Rejects an excluded recipient that occurs more than once, or that is also active.
- Rejects a device ID of 0 after another device.
- Rejects an empty payload.
- Does not limit the recipient count. It limits only the memory that it allocates in advance, to 6000 entries.

### Received format

```
version (1 byte, 0x22)
C (32 bytes)
AT (16 bytes)
ephemeral_public (32 bytes)
ciphertext (the remaining bytes)
```

The functions that build this format always write `0x22`, even if the sent message had `0x23`. This matches `SEALED_SENDER_V2_UUID_FULL_VERSION` in the Rust reference. `V2BuildReceivedMessage` writes this format and ignores its version argument. `v2ParseReceivedMessage` needs at least 81 bytes (`v2ReceivedMinSize`) after the version byte. It accepts every version byte with the high nibble 2.

### Decrypt

`SealedSenderV2DecryptToUSMC` reads the sent format and needs the recipient's Service ID to find `C_i` and `AT_i`. `SealedSenderV2DecryptReceivedToUSMC` reads the received format. Both then:

1. Compute `dhKey` from `DH(our.identity_private, E.public)`, as in encryption, and `M = dhKey XOR C`.
2. Derive `r` from `M` and compute its public key. It must equal `E.public`, compared in constant time. This shows that the message was built correctly.
3. Derive `K` from `M`, decrypt the payload and deserialize the USMC.
4. Check that the sender UUID in the certificate is a Service ID string, ACI or PNI. In the sent format, an empty value returns `*CertificateError` and any other malformed value returns `*V2OperationError`. In the received format, both return `ErrV2ReceivedDeserializeFailed`. The authentication tag binds only the identity key, so it does not detect a malformed UUID.
5. Compute the authentication tag from `DH(our.identity_private, sender.identity_public)`, and compare it with `AT` in constant time.

### Server fan-out

`ParseSealedSenderV2SentMessage` parses a sent message and keeps a reference to its bytes. `MessageForRecipient` then builds the received format for one Service ID, without any key. For an excluded recipient, the result has no key material.

`SerializedRecipientView` returns 13 bytes that describe one recipient. With them, the package function `MessageForRecipient` builds the received format from the sent bytes, without parsing the message again:

| Bytes | Content |
|---|---|
| 0 | Version of the view, `0x01` |
| 1 to 4 | Offset of the shared bytes, `uint32` big-endian |
| 5 to 8 | Offset of the key material, `uint32` big-endian |
| 9 to 12 | Length of the key material, `uint32` big-endian |

## Version dispatch

`SealedSenderDecryptToUSMC` reads the version byte:

| Version byte | Action |
|---|---|
| `0x22`, `0x23`, with a Service ID argument | Decrypts the v2 sent format |
| `0x22`, `0x23`, without a Service ID argument | Decrypts the v2 received format |
| High nibble 0 or 1 | Decrypts v1 |
| Any other | Returns `ErrUnsupportedVersion` |

## Full decryption

`SealedSenderDecrypt` and `SealedSenderDecryptWithKyber`:

1. Call `SealedSenderDecryptToUSMC` without a Service ID. A v2 message must be in the received format.
2. Validate the sender certificate with the trust root and the timestamp. A certificate that is not valid returns `*CertificateError`. An unknown server certificate ID returns `ErrUnknownServerCertificateID`.
3. Return `ErrSelfSend` if the device ID of the sender is the local one, and its UUID or phone number is also the local one. A phone number counts only if both values are set and not empty.
4. Decrypt the inner `PREKEY_MESSAGE` or `MESSAGE` with the session cipher. The cipher gets the local address and the sender's address, so the addresses an inner message carries are checked ([address binding](../message-types/engineering.md#address-binding)). An inner message without addresses is accepted after its MAC check.

`SealedSenderDecryptWithKyber` also takes a Kyber pre-key store, for PQXDH sessions.

For an inner `PREKEY_MESSAGE`, both functions call `Cipher.DecryptPreKeyMessage` and do not return its `DeferredActions`. The caller never gets the session record passed to `StoreSession`, on success or on error. The session store must keep the record `StoreSession` receives as its own entry, hand out copies from `LoadSession`, and call `Destroy()` on the entry it replaces. A store that copies in `StoreSession` cannot get the passed record back through these functions, so that record's guarded memory stays in use until the process ends. See [store contracts](../state-and-stores/engineering.md#sessions).

## Secrets in memory

- Shared secrets and private key copies in stack arrays are cleared with `crypto.ZeroizeArray32`, in most functions with `defer`.
- `secret.New(data)` moves derived keys and private key copies into locked memory and wipes the source. `Destroy()` releases them.
- The recipient loop of v2 encryption clears its shared secrets directly in each iteration. Do not use `defer` there. It runs only when the function returns, so secrets of earlier recipients would stay in memory.

## Errors

| Type | Meaning |
|---|---|
| `*Error` | Sentinel errors, matched by kind with `errors.Is` |
| `*V1StructureError` | The input is empty, or a v1 message lacks a field, is too short or has a wrong MAC |
| `*V2InputError` | The input of a v2 operation is not valid: the lengths of the destination and session lists differ, the USMC or a session is nil, a session has no remote identity key, the recipient is not in the message, or a check of the sent format failed |
| `*V2ParseError` | The sent format does not parse, or a destination name in v2 encryption is not a Service ID. Can wrap a cause |
| `*V2OperationError` | The random generator, HKDF or AES-GCM-SIV failed in v2 encryption, or HKDF or AES-GCM-SIV failed in decryption of the sent format. For the sent format, also a message, USMC or sender Service ID that does not parse. Wraps the cause |
| `*CertificateError` | The sender certificate is nil, a certificate or USMC lacks a field, the UUID in a sender certificate is not valid, or the sender certificate is not valid |
| `*IdentityStoreError` | The identity store has no key for the address |
| `*RecipientViewError` | A serialized recipient view is not valid. Matches `ErrInvalidRecipientView` |

Sentinels of type `*Error`:

- `ErrSenderKeyMismatch`, `ErrSelfSend`, `ErrUnsupportedVersion`, `ErrUnsupportedMessageType`, `ErrUnknownUSMCType`
- `ErrInvalidDeviceID`, `ErrDeviceIDOverflow`, `ErrInvalidRegistrationID`, `ErrUnknownServerCertificateID`
- For the v2 received format: `ErrV2ReceivedMessageTooShort`, `ErrV2ReceivedUnsupportedVersion`, `ErrV2ReceivedEphemeralKeyMismatch`, `ErrV2ReceivedDecryptFailed`, `ErrV2ReceivedAuthTagMismatch`, `ErrV2ReceivedDeserializeFailed`. The last one replaces every error from the parse of the USMC and does not wrap it.

`ErrServerCertificateRevoked` is exported, but no code returns it. A revoked certificate only fails validation.

Other sentinels are `ErrRecipientNotInMessage`, `ErrMessageNotParsedFromBytes` (the message value has no reference to its bytes) and `ErrEmptyKeyMaterial` (a secret that goes into HKDF is empty).

Errors from protobuf, key decoding, key agreement, locked memory, the stores and the session cipher are returned unchanged, unless this section says otherwise.

## Tests

The tests are next to the code in `pkg/sealed/*_test.go`.
