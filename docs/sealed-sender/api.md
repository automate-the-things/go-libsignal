# Sealed sender: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/sealed`. The behavior is in [engineering.md](engineering.md).

## Encrypt

`SealedSenderEncrypt` is the usual entry point for one recipient. It writes v1. `SealedSenderMultiRecipientEncrypt` writes v2, and takes one session for each destination.

```go
func SealedSenderEncrypt(
    destination *protocol.SignalAddress,
    senderCert *SenderCertificate,
    plaintext []byte,
    sessionStore store.Session,
    identityStore store.IdentityKey,
) ([]byte, error)

func SealedSenderEncryptFromUSMC(
    destination *protocol.SignalAddress,
    usmc *UnidentifiedSenderMessageContent,
    identityStore store.IdentityKey,
) ([]byte, error)

func SealedSenderMultiRecipientEncrypt(
    destinations []*protocol.SignalAddress,
    destinationSessions []*record.Session,
    excludedRecipients []protocol.ServiceId,
    usmc *UnidentifiedSenderMessageContent,
    identityStore store.IdentityKey,
) ([]byte, error)
```

`SealedSenderEncrypt` encrypts with the session cipher, which stores the advanced session through `sessionStore` before the message is sealed. The caller stores nothing. When a later step fails, the stored session stays advanced. `SealedSenderEncryptFromUSMC` and `SealedSenderMultiRecipientEncrypt` change no session, and the second only reads `destinationSessions`. With them, the caller encrypts the inner message with the [session cipher](../session-cipher/api.md), which stores the session, before it seals the message.

## Decrypt

`SealedSenderDecrypt` does the full decryption. `SealedSenderDecryptWithKyber` does the same and supports PQXDH sessions. The `ToUSMC` functions do not validate the sender certificate. If you use them, call `Validate` on `usmc.Sender()` before you trust the sender.

```go
func SealedSenderDecryptToUSMC(
    ciphertext []byte,
    identityStore store.IdentityKey,
    recipientServiceId ...protocol.ServiceId,
) (*UnidentifiedSenderMessageContent, error)

func SealedSenderDecrypt(
    ciphertext []byte,
    trustRoot ecc.ECPublicKeyable,
    timestamp uint64,
    localUUID string,
    localE164 *string,
    localDeviceID uint32,
    sessionStore store.Session,
    identityStore store.IdentityKey,
    preKeyStore store.PreKey,
    signedPreKeyStore store.SignedPreKey,
) (*SealedSenderDecryptionResult, error)

func SealedSenderDecryptWithKyber(
    ciphertext []byte,
    trustRoot ecc.ECPublicKeyable,
    timestamp uint64,
    localUUID string,
    localE164 *string,
    localDeviceID uint32,
    sessionStore store.Session,
    identityStore store.IdentityKey,
    preKeyStore store.PreKey,
    signedPreKeyStore store.SignedPreKey,
    kyberPreKeyStore store.KyberPreKey,
) (*SealedSenderDecryptionResult, error)

func SealedSenderV2DecryptToUSMC(
    ciphertext []byte,
    recipientServiceId protocol.ServiceId,
    identityStore store.IdentityKey,
) (*UnidentifiedSenderMessageContent, error)

func SealedSenderV2DecryptReceivedToUSMC(
    ciphertext []byte,
    identityStore store.IdentityKey,
) (*UnidentifiedSenderMessageContent, error)
```

`SealedSenderDecrypt` and `SealedSenderDecryptWithKyber` store the changed session through `sessionStore` before they return the plaintext. For a pre-key message they also save the sender's identity key, mark the Kyber pre-key used and remove the one-time pre-key, in that order. When the inner message does not decrypt, they store nothing. The caller stores nothing. The `ToUSMC` functions change no session: the caller decrypts `usmc.Contents()` with the session cipher, which stores the session.

## Certificates

```go
func NewServerCertificate(keyID uint32, key ecc.ECPublicKeyable, trustRoot ecc.ECPrivateKeyable) (*ServerCertificate, error)
func DeserializeServerCertificate(data []byte) (*ServerCertificate, error)
func (sc *ServerCertificate) Validate(trustRoot ecc.ECPublicKeyable) (bool, error)

func NewSenderCertificate(senderUUID string, senderE164 *string, key ecc.ECPublicKeyable, senderDevice uint32, expiration uint64, signer *ServerCertificate, signerKey ecc.ECPrivateKeyable) (*SenderCertificate, error)
func DeserializeSenderCertificate(data []byte) (*SenderCertificate, error)
func (sc *SenderCertificate) Validate(trustRoot ecc.ECPublicKeyable, validationTime uint64) (bool, error)
func (sc *SenderCertificate) ValidateWithTrustRoots(roots []ecc.ECPublicKeyable, validationTime uint64) (bool, error)
func (sc *SenderCertificate) Signer() (*ServerCertificate, error)
```

`Validate` returns false and no error for a certificate that is not valid. If a sender certificate names a server certificate that is not known, `Validate`, `ValidateWithTrustRoots` and `Signer` return an error. Check both results.

The accessors:

```go
func (sc *ServerCertificate) KeyID() uint32
func (sc *ServerCertificate) Key() ecc.ECPublicKeyable
func (sc *ServerCertificate) Serialize() []byte
func (sc *ServerCertificate) Certificate() []byte
func (sc *ServerCertificate) Signature() []byte

func (sc *SenderCertificate) SenderUUID() string
func (sc *SenderCertificate) SenderE164() *string
func (sc *SenderCertificate) Key() ecc.ECPublicKeyable
func (sc *SenderCertificate) SenderDevice() uint32
func (sc *SenderCertificate) Expiration() uint64
func (sc *SenderCertificate) Serialize() []byte
func (sc *SenderCertificate) Certificate() []byte
func (sc *SenderCertificate) Signature() []byte
```

`Serialize` returns the whole certificate. `Certificate` returns only the signed bytes. `Expiration` is in milliseconds since the Unix epoch. The byte slices are not copies. Do not change them, or the input of a `Deserialize` function.

## Content

```go
func NewUnidentifiedSenderMessageContent(msgType uint32, sender *SenderCertificate, contents []byte, contentHint ContentHint, groupID []byte) (*UnidentifiedSenderMessageContent, error)
func DeserializeUnidentifiedSenderMessageContent(data []byte) (*UnidentifiedSenderMessageContent, error)
func (u *UnidentifiedSenderMessageContent) Type() uint32
func (u *UnidentifiedSenderMessageContent) Sender() *SenderCertificate
func (u *UnidentifiedSenderMessageContent) Contents() []byte
func (u *UnidentifiedSenderMessageContent) ContentHint() ContentHint
func (u *UnidentifiedSenderMessageContent) GroupID() []byte
func (u *UnidentifiedSenderMessageContent) Serialize() []byte

type ContentHint uint32

func ContentHintFromRaw(raw uint32) ContentHint
func (c ContentHint) IsKnown() bool
func (c ContentHint) Raw() uint32
```

The byte slices are not copies. The message types and the content hints are in [engineering.md](engineering.md#usmc). `NewUnidentifiedSenderMessageContent` does not check the message type.

## Server fan-out

```go
func ParseSealedSenderV2SentMessage(data []byte) (*SealedSenderV2SentMessage, error)
func (m *SealedSenderV2SentMessage) Version() byte
func (m *SealedSenderV2SentMessage) FullMessage() []byte
func (m *SealedSenderV2SentMessage) OffsetOfSharedBytes() (int, error)
func (m *SealedSenderV2SentMessage) RangeForRecipient(serviceID protocol.ServiceId) (start, end int, err error)
func (m *SealedSenderV2SentMessage) MessageForRecipient(serviceID protocol.ServiceId) ([]byte, error)
func (m *SealedSenderV2SentMessage) SerializedRecipientView(serviceID protocol.ServiceId) ([]byte, error)

func MessageForRecipient(fullMessageData, serializedRecipientView []byte) ([]byte, error)
func V2BuildReceivedMessage(_ byte, encryptedMKey, authTag, ephPub, encryptedPayload []byte) []byte
```

A server needs only these functions. They use no private key. The parsed message keeps a reference to `data`, and `FullMessage` returns it. Do not change it.

```go
type SealedSenderV2SentMessage struct {
    Recipients       map[string]*SealedSenderV2SentMessageRecipient
    EphemeralPublic  []byte
    EncryptedPayload []byte
    RecipientOrder   []string
}

type SealedSenderV2SentMessageRecipient struct {
    DeviceIDs         []uint32
    RegistrationIDs   []uint16
    EncryptedMKey     []byte
    AuthTag           []byte
    KeyMaterialOffset int
    KeyMaterialLength int
}
```

The keys of `Recipients` are Service ID strings. `RecipientOrder` lists them in the order of the message. `KeyMaterialOffset` is an offset in `FullMessage()`. For an excluded recipient, all fields are empty or 0.

`V2ReceivedMessage` is the struct of the received format. No exported function takes or returns it.

## Result

```go
type SealedSenderDecryptionResult struct {
    SenderUUID string
    SenderE164 *string
    DeviceID   uint32
    Message    []byte
}
```

`Message` is the plaintext of the inner message.

## Constants and errors

The version bytes are `SealedSenderV1Version` (`0x11`), `SealedSenderV2VersionUUID` (`0x22`) and `SealedSenderV2VersionServiceId` (`0x23`). The error types and sentinels are in [engineering.md](engineering.md#errors).
