# zkgroup: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md).

## Server parameters

`GenerateServerSecretParams` makes all key pairs of the server from 32 bytes of randomness. The order follows the Rust reference implementation. These key pairs come from one shared SHO, with the label `Signal_ZKGroup_20200424_Random_ServerSecretParams_Generate`, in this order:

| Step | Field | storageLen | numAttrs |
|---|---|---|---|
| 1 | `AuthCredentialsKeyPair` | 4 | 3 |
| 2 | `ProfileKeyCredentialsKeyPair` | 4 | 4 |
| 3 | `SigKeyPair` | - | - |
| 4 | `ReceiptCredentialsKeyPair` | 4 | 2 |
| 5 | `PniCredentialsKeyPair` | 6 | 6 |
| 6 | `ExpiringProfileKeyCredentialsKeyPair` | 5 | 5 |
| 7 | `AuthCredentialsWithPniKeyPair` | 5 | 5 |

`GenericCredentialKeyPair` and `EndorsementKeyPair` use the randomness directly, each with its own SHO.

The credential key pairs in the table use the hard-coded `LegacySystemParams` from the Rust reference implementation. `GenericCredentialKeyPair` uses `zkcredential.GetSystemParams`, which derives its parameters from an SHO with a fixed label.

`SigKeyPair` is a Schnorr key pair on Ristretto255. It signs with `poksho.Sign`, see [poksho](../poksho/engineering.md#signatures). `ServerSecretParams.Sign` derives the signature randomness with the label `Signal_ZKGroup_20200424_Random_ServerSecretParams_Sign`.

`ServerPublicParams` has the public key of each key pair in `ServerSecretParams`. `EndorsementPublicKey` is a `*zkcredential.ServerRootPublicKey`.

`GenericServerSecretParams` is a separate parameter set for backup and call link credentials. Its public part is `GenericServerPublicParams`.

## Time rules

Use timestamps that are whole days (multiples of `SecondsPerDay`). Another value can act as a fingerprint for one user. The client side therefore rejects a credential whose time is not day aligned.

| Check | Rule |
|---|---|
| `CheckAuthCredentialRedemptionTime` | From 1 day before to 2 days after the redemption time, both included |
| Backup auth and call link auth `Verify` | The same window |
| `ReceiveAuthCredentialWithPniZkc`, `ReceiveCallLinkAuthCredential` | Day aligned |
| Backup auth `Receive` | Day aligned, and equal to the expected redemption time |
| Create call link `Receive` | Day aligned |
| `ReceiveExpiringProfileKeyCredential` | Day aligned, with 1 to 7 whole days left |
| `VerifyExpiringProfileKeyCredentialPresentation` | The expiration must be after the current time |
| `ReceiveReceiptCredential` | Day aligned |
| Group send endorsement receive | Day aligned, at least 2 hours and at most 7 days ahead |
| `GroupSendFullToken.Verify` | The current time must not be after the expiration |
| Create call link `Verify` | From the timestamp to less than 30 hours later |

`VerifyAuthCredentialWithPniZkcPresentation` and `VerifyReceiptCredentialPresentation` do not take the current time. The caller checks it.

## Groups

`DeriveGroupSecretParams` derives all group values from the master key with the label `Signal_ZKGroup_20200424_GroupMasterKey_GroupSecretParams_DeriveFromMasterKey`: the group ID, the blob key, the UID encryption key pair and the profile key encryption key pair.

A blob is encrypted with AES-256-GCM-SIV:

```
ciphertext || tag (16) || nonce (12) || 0x00
```

`EncryptBlobWithPadding` puts a 4-byte big-endian padding length before the plaintext, and the padding after it.

A service ID and a profile key are encrypted as two points each. `EncryptServiceID` uses the domain `Signal_ZKGroup_20230419_UidEncryption`. `EncryptProfileKey` uses `Signal_ZKGroup_20231011_ProfileKeyEncryption`. The generator points of both domains are hard-coded.

### Attribute points

`NewUIDStructFromServiceID` maps a service ID to two points:

- `M1` comes from an SHO with the label `Signal_ZKGroup_20200424_UID_CalcM1` over `ServiceIdBinary()`.
- `M2` is `LizardEncode` of the UUID. Lizard is reversible, so decryption can get the UUID back.

`LizardDecode` and `Decode253Bits` use `pkg/crypto/elligator`.

## Auth credentials

An auth credential binds an ACI, a PNI and a redemption time. The version is `AuthCredentialWithPniVersionZkc` (3). The label is `20240222_Signal_AuthCredentialZkc`.

A serialized credential is 265 bytes: version `0x03`, credential (96), ACI UID struct (80), PNI UID struct (80), redemption time (8, little-endian).

A serialized presentation has the version `0x03`, the proof in bincode form, the ACI ciphertext (64), the PNI ciphertext (64) and the redemption time (8, little-endian). `DeserializeAnyAuthCredentialPresentation` accepts only this version. Another version gives `ErrUnknownPresentationVersion`.

## Profile key credentials

A profile key credential proves that a user has a certain profile key. It binds the key to an ACI and an expiration time. The server issues it without seeing the profile key, with the blind issuance of section 5.9 of Chase-Perrin-Zaverucha:

1. The client makes a `profileKeyCredentialRequestKeyPair` with a secret scalar `y` and the point `Y = y * G`.
2. It blinds the two profile key points: `D1 = r1 * G`, `D2 = r1 * Y + M3`, `E1 = r2 * G`, `E2 = r2 * Y + M4`.
3. The server verifies the request proof against the profile key commitment. It issues a `blindedExpiringProfileKeyCredential` with the values `(t, U, S1, S2)`.
4. The client verifies the issuance proof and unblinds: `V = S2 - y * S1`.

`GetProfileKeyVersion` returns a `*ProfileKeyVersion`. Its field `ASCII` has 64 hexadecimal characters.

### Presentation versions

| Constant | Byte | Support |
|---|---|---|
| `PresentationVersion1` | 0 | Parse only |
| `PresentationVersion2` | 1 | Parse only |
| `PresentationVersion3` | 2 | Create, parse and verify |
| `PresentationVersion4` | 3 | Create, parse and verify |

Version 4 adds the equation `C_y5 = z * G_y5` to the proof of version 3.

| Versions | Layout after the version byte |
|---|---|
| 3 and 4 | Points C_x0, C_x1, C_y1 to C_y5, C_V, proof length (8), proof, UID ciphertext (64), profile key ciphertext (64), expiration (8) |
| 1 and 2 | Points C_x0, C_x1, C_y1 to C_y4, C_V, C_z, proof length (8), proof and the two ciphertexts. No expiration |

Integers are little-endian. For versions 1 and 2, `GetExpirationTime` returns false.

`ToStructurallyValidV1PresentationBytes` returns 713 bytes that parse as version 1. The proof in them is not valid. It is for a reader that needs only the ciphertexts.

### Other formats

| Object | Layout |
|---|---|
| Request | `0x00`, Y, D1, D2, E1, E2, proof |
| Commitment | `0x00`, J1, J2, J3 (97 bytes) |
| Response | `0x00`, t, U, S1, S2, expiration (8, little-endian), proof |

## Receipt credentials

A receipt credential proves the purchase of a subscription or a donation. A `receiptCredentialRequestKeyPair` blinds the receipt serial, so the server does not see it during issuance. The server answers with a `blindedReceiptCredential`, and the client unblinds it.

The presentation reveals the serial, the expiration time and the level. It is 329 bytes: `0x00`, points C_x0, C_x1, C_y1, C_y2, C_V, proof length (8), proof, expiration (8), level (8), serial (16). Integers are little-endian.

## Group send endorsements

The server issues endorsements for all members in one response. The client gets them in the order of its own input.

- `DefaultExpiration` returns the start of the current day plus 2 days. If less than 25 hours remain until then, it adds 1 day.
- `ForExpiration` derives a key pair for one expiration. It hashes the expiration through `groupSendDerivedKeyPairTagInfo` with the label `20240215_Signal_GroupSendEndorsement`.
- `sortPoints` puts the points in a fixed order. It doubles each point and compares the compressed 32 bytes. This matches `double_and_compress_batch` in Rust.

A client combines endorsements with `CombineGroupSendEndorsements`, takes one out with `Remove`, and makes a token with `ToToken`.

A serialized response has `0x00`, the number of endorsements (8), the points (32 each), the proof length (8), the proof and the expiration (8). Integers are little-endian.

## Backup auth credentials

A backup auth credential gives access to the message or media backup service. The backup ID is 16 bytes, derived from the backup key and the ACI. The credential label is `20231003_Signal_BackupAuthCredential`.

An SHO with the label `20231003_Signal_BackupId` maps the backup ID to a Ristretto255 point. The point is blinded at issuance and revealed at presentation.

`NewBackupAuthCredentialRequestContext` is deterministic: the same backup key and ACI give the same request. Its label is `20231003_Signal_BackupAuthCredentialRequest`. It accepts only an ACI.

| Object | Layout |
|---|---|
| Request | 97 bytes, with the reserved byte first |
| Response | `0x00`, redemption time (8), level (8), type (8), blinded credential and proof in bincode form |
| Presentation | `0x00`, level (8), type (8), redemption time (8), proof in bincode form, backup ID (16) |

Integers are little-endian. The parsers reject an unknown level or type.

## Call link credentials

`DeriveCallLinkSecretParams` derives a UID encryption key pair from the root key. It uses at most `CallLinkRootKeyMaxBytesForSHO` (16) bytes of the root key, with the label `Signal_ZKGroup_20230419_CallLinkSecretParams_DeriveFromRootKey`. `DecryptUID` accepts only an ACI.

| Credential | Label | Binds |
|---|---|---|
| Auth | `20230421_Signal_CallLinkAuthCredential` | ACI and redemption time. The presentation ties it to one call link, through the UID key of that link |
| Create | `20230413_Signal_CreateCallLinkCredential` | ACI, timestamp and room ID |

The room ID becomes a point through the label `20230413_Signal_CallLinkRoomId`. It is blinded at issuance, with the request label `20230413_Signal_CreateCallLinkCredentialRequest`, and revealed at presentation.

## Common encodings

- **Reserved byte**: most objects start with `0x00`. `Serialize` adds it and `Deserialize` removes it. Auth credentials and the auth and profile key presentations start with a version byte instead. A serialized `UIDStruct` has no prefix.
- **Service ID**: `ServiceIdBinary()` returns the 16 UUID bytes for an ACI, and `0x01 || UUID` (17 bytes) for a PNI.
- **Timestamp**: 8 bytes, little-endian on the wire. `HashInto` absorbs the big-endian form, so a `Timestamp` is a `zkcredential.PublicAttribute`.

Scalars from short values:

- `scalarFromBytesModOrder` reads 32 little-endian bytes and reduces them modulo the order of the Ristretto255 scalar field.
- `encodeRedemptionTime` puts a big-endian `uint32` in the first 4 of 32 bytes, then reduces. Only tests call it.
- `encodeReceiptSerialBytes` puts the serial in the first 16 of 32 bytes, then reduces.

## Constants

| Constant | Value | Meaning |
|---|---|---|
| `RandomnessLen` | 32 | Randomness for each call |
| `UUIDLen` | 16 | UUID |
| `ProfileKeyLen` | 32 | Profile key |
| `ProfileKeyVersionLen` | 32 | Profile key version, raw |
| `ProfileKeyVersionEncodedLen` | 64 | Profile key version, as ASCII |
| `GroupMasterKeyLen` | 32 | Group master key |
| `GroupIdentifierLen` | 32 | Group identifier |
| `SignatureLen` | 64 | Server signature |
| `AccessKeyLen` | 16 | Access key |
| `ReceiptSerialLen` | 16 | Receipt serial |
| `AESKeyLen` | 32 | Blob key |
| `AESGCMNonceLen` | 12 | Blob nonce |
| `AESGCMTagLen` | 16 | Blob tag |
| `ReservedLen` | 1 | Reserved byte |
| `SecondsPerDay` | 86400 | Seconds in a UTC day |

`pkg/zkgroup/constants.go` has the wire lengths of the Rust objects. This includes objects that this package does not serialize, for example `GroupSecretParamsLen` (289) and `ServerPublicParamsLen` (673).

## Secrets in memory

- `GroupSecretParams.Zeroize` clears the master key and the blob key. It does not clear the two encryption key pairs.
- `SignatureKeyPair.Zeroize` clears the signing key and sets both keys to nil. Do not use the pair after that.

## Errors

`ErrVerificationFailure` and `ErrDeserializationFailure` are sentinels. Check them with `errors.Is`.

| Error | Unwraps to | Cause |
|---|---|---|
| `ZkGroupVerificationFailure` | `ErrVerificationFailure` | A proof, a time rule or a decryption check failed. Also a failed key derivation or proof creation, a negative padding length, and an invalid point in `DeserializeCreateCallLinkCredentialRequest` |
| `ZkGroupDeserializationFailure` | `ErrDeserializationFailure` | Malformed bytes |
| `ErrUnknownPresentationVersion` | `ErrDeserializationFailure` | Unknown version byte, or a `presentationVersion` argument that is not version 3 or 4 |
| `ErrInvalidCredentialLength` | `ErrDeserializationFailure` | Wrong length of an auth credential or a `UIDStruct` |
| `ErrTrailingBytes` | `ErrDeserializationFailure` | Bytes left after the object |
| `ErrDataTooShort` | nothing | The bytes end too early, or a length field is larger than the bytes that follow it |
| `ErrUnexpectedReservedByte` | nothing | The first byte is not `0x00` |
| `ErrInvalidServiceIDKind` | nothing | An ACI was needed |
| `ErrGeneratingSigningKey` | the cause | The signing key could not be generated |
| `ErrGeneratingSignatureKeyPair` | the cause | The signature key pair could not be generated |
| `ErrGeneratingEndorsementKeyPair` | the cause | The endorsement key pair could not be generated |

Some backup, call link and group send endorsement functions return an error of `pkg/zkcredential` without a wrapper, for example `BackupAuthCredentialPresentation.Verify` and `GroupSendFullToken.Verify`. The server signature functions return an error of `pkg/poksho`. These errors do not match the two sentinels. A caller must treat every non-nil error as a failure, not only the kinds in this table.

`ErrInvalidReceiptPresentation`, `ErrInvalidBackupAuthPresentation`, `ErrInvalidCallLinkAuthPresentation` and `ErrInvalidCreateCallLinkPresentation` are exported, but no function in `pkg/` returns them.

## Tests

The tests are next to the code in `pkg/zkgroup/*_test.go`. `pkg/zkgroup/fuzz_test.go` has the fuzz tests.
