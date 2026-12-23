# Sealed sender: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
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

`Validate` returns false and no error for a certificate that is not valid. Check both results.

## Content

```go
func NewUnidentifiedSenderMessageContent(msgType uint32, sender *SenderCertificate, contents []byte, contentHint ContentHint, groupID []byte) (*UnidentifiedSenderMessageContent, error)
func DeserializeUnidentifiedSenderMessageContent(data []byte) (*UnidentifiedSenderMessageContent, error)
func ContentHintFromRaw(raw uint32) ContentHint
```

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

A server needs only these functions. They use no private key.

## Result

```go
type SealedSenderDecryptionResult struct {
    SenderUUID string
    SenderE164 *string
    DeviceID   uint32
    Message    []byte
}
```
