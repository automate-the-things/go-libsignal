# Message types: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/protocol`. The rules behind each function are in [engineering.md](engineering.md).

## Common interface

```go
type CiphertextMessage interface {
    Serialize() ([]byte, error)
    Type() uint32
}
```

`SignalMessage`, `PreKeySignalMessage`, `SenderKeyMessage`, `SenderKeyDistributionMessage` and `PlaintextContent` implement it. `Type()` returns a message type constant. `Serialize()` returns the bytes to send, except for `SenderKeyMessage`: send the result of `SignedSerialize()`.

## Read received messages

```go
func NewSignalMessageFromBytes(serialized []byte, serializer SignalMessageSerializer) (*SignalMessage, error)
func NewPreKeySignalMessageFromBytes(serialized []byte, serializer PreKeySignalMessageSerializer, msgSerializer SignalMessageSerializer) (*PreKeySignalMessage, error)
func NewSenderKeyMessageFromBytes(serialized []byte, serializer SenderKeyMessageSerializer) (*SenderKeyMessage, error)
func NewSenderKeyDistributionMessageFromBytes(serialized []byte, serializer SenderKeyDistributionMessageSerializer) (*SenderKeyDistributionMessage, error)
func NewPlaintextContentFromBytes(serialized []byte) (*PlaintextContent, error)
func DeserializeDecryptionErrorMessage(data []byte) (*DecryptionErrorMessage, error)
```

`DecryptionErrorMessage` has no `Type()`, so it is not a `CiphertextMessage`. Send it inside a `PlaintextContent`.

## Build a message

The ciphers and session builders call these. A program that uses them does not need to.

```go
func NewSignalMessage(messageVersion int, counter, previousCounter uint32, macKey []byte, senderRatchetKey ecc.ECPublicKeyable, ciphertext []byte, senderIdentityKey, receiverIdentityKey *identity.Key, serializer SignalMessageSerializer, pqRatchetMsg []byte, localAddress, remoteAddress *SignalAddress) (*SignalMessage, error)
func NewPreKeySignalMessage(version int, registrationID uint32, preKeyID *optional.Uint32, signedPreKeyID uint32, baseKey ecc.ECPublicKeyable, identityKey *identity.Key, message *SignalMessage, serializer PreKeySignalMessageSerializer, msgSerializer SignalMessageSerializer) (*PreKeySignalMessage, error)
func NewPreKeySignalMessageWithKyber(version int, registrationID uint32, preKeyID *optional.Uint32, signedPreKeyID uint32, baseKey ecc.ECPublicKeyable, identityKey *identity.Key, message *SignalMessage, serializer PreKeySignalMessageSerializer, msgSerializer SignalMessageSerializer, kyberPreKeyID *optional.Uint32, kyberCiphertext []byte) (*PreKeySignalMessage, error)
func NewSenderKeyMessage(distributionID [16]byte, keyID uint32, iteration uint32, ciphertext []byte, signatureKey ecc.ECPrivateKeyable, serializer SenderKeyMessageSerializer) (*SenderKeyMessage, error)
func NewSenderKeyMessageWithVersion(version uint32, distributionID [16]byte, keyID uint32, iteration uint32, ciphertext []byte, signatureKey ecc.ECPrivateKeyable, serializer SenderKeyMessageSerializer) (*SenderKeyMessage, error)
func NewSenderKeyDistributionMessage(distributionID [16]byte, id uint32, iteration uint32, chainKey []byte, signatureKey ecc.ECPublicKeyable, serializer SenderKeyDistributionMessageSerializer, messageVersion uint32) *SenderKeyDistributionMessage
func NewSenderKeyDistributionMessageFromSecret(distributionID [16]byte, id uint32, iteration uint32, chainKey *secret.Secret, signatureKey ecc.ECPublicKeyable, serializer SenderKeyDistributionMessageSerializer, messageVersion uint32) *SenderKeyDistributionMessage
func NewPlaintextContent(body []byte) *PlaintextContent
```

- `NewSignalMessage` binds the addresses only when both are given and `SerializeAddresses` accepts them.
- `NewSenderKeyDistributionMessage` copies the chain key. The caller erases its own slice. It panics when the locked memory for the copy cannot be allocated.
- `NewSenderKeyDistributionMessageFromSecret` takes ownership of `chainKey`.
- `NewPlaintextContent` adds the first byte and the padding byte to `body`.

Each session and group message type also has a `...Structure` type with its fields, a `...Serializer` interface that converts the structure to and from bytes, and a `New...FromStruct` constructor.

## Read the fields

| Type | Methods |
|---|---|
| `SignalMessage` | `MessageVersion`, `SenderRatchetKey`, `Counter`, `Body` (the ciphertext), `PqRatchetKey`, `Addresses`, `Structure` |
| `PreKeySignalMessage` | `MessageVersion`, `RegistrationID`, `PreKeyID`, `SignedPreKeyID`, `BaseKey`, `IdentityKey`, `KyberPreKeyID`, `KyberCiphertext`, `WhisperMessage` (the `SignalMessage` inside) |
| `SenderKeyMessage` | `Version`, `DistributionID`, `KeyID`, `Iteration`, `Ciphertext`, `Signature` |
| `SenderKeyDistributionMessage` | `Version`, `DistributionID`, `ID`, `Iteration`, `ChainKey`, `SignatureKey`, `Release` |
| `PlaintextContent` | `Body` |
| `DecryptionErrorMessage` | `RatchetKey` (nil when absent), `Timestamp`, `DeviceID`, `Serialize` |

`ChainKey()` returns a copy of a secret, and `Serialize()` of a `SenderKeyDistributionMessage` returns bytes that contain it. The caller erases both. Call `Release()` when the message is no longer needed.

## Check a SignalMessage

```go
func (s *SignalMessage) VerifyMac(messageVersion int, senderIdentityKey, receiverIdentityKey *identity.Key, macKey []byte) error
func (s *SignalMessage) VerifyMacWithAddresses(messageVersion int, senderIdentityKey, receiverIdentityKey *identity.Key, macKey []byte, sender, recipient *SignalAddress) error
```

The session cipher calls these. A program that uses the session cipher does not need to. `messageVersion` has no effect on the result.

## Report a decryption error

```go
func NewDecryptionErrorMessage(timestamp uint64, deviceID uint32, ratchetKey ecc.ECPublicKeyable) (*DecryptionErrorMessage, error)
func DecryptionErrorMessageForOriginal(originalBytes []byte, originalMsgType uint32, originalTimestamp uint64, originalSenderDeviceID uint32, msgSerializer SignalMessageSerializer, preKeyMsgSerializer PreKeySignalMessageSerializer) (*DecryptionErrorMessage, error)
func PlaintextContentFromDEM(dem *DecryptionErrorMessage) (*PlaintextContent, error)
func ExtractDecryptionErrorMessageFromSerializedContent(body []byte) (*DecryptionErrorMessage, error)
```

To send a report:

1. Build it from the failed message with `DecryptionErrorMessageForOriginal`.
2. Wrap it with `PlaintextContentFromDEM`.
3. Send the serialized content.

To read one, pass `Body()` of the received `PlaintextContent` to `ExtractDecryptionErrorMessageFromSerializedContent`.

## Service IDs and addresses

```go
func NewACI(uuid [16]byte) ServiceId
func NewPNI(uuid [16]byte) ServiceId
func NewServiceId(kind ServiceIdKind, uuid [16]byte) ServiceId
func ServiceIdFromString(kind ServiceIdKind, uuidStr string) (ServiceId, error)
func ServiceIdFromServiceIdString(s string) (ServiceId, error)
func ServiceIdFromBinary(data []byte) (ServiceId, error)
func ServiceIdFromFixedWidthBinary(data [17]byte) (ServiceId, error)

func NewSignalAddress(name string, deviceID uint32) *SignalAddress
func NewSignalAddressStrict(name string, deviceID uint32) (*SignalAddress, error)
func IsCanonicalServiceIdAddress(addr *SignalAddress) bool
func SerializeAddresses(sender, recipient *SignalAddress) []byte

func (s ServiceId) Kind() ServiceIdKind
func (s ServiceId) UUID() [16]byte

func (s *SignalAddress) Name() string
func (s *SignalAddress) DeviceID() uint32

func NewSenderKeyName(groupID string, sender *SignalAddress) *SenderKeyName
func (n *SenderKeyName) GroupID() string
func (n *SenderKeyName) Sender() *SignalAddress
```

Use `ServiceId.String()` as the address name. Use `NewSignalAddressStrict` for a device ID from untrusted input.

A `SignalMessage` carries the sender and recipient addresses (field 6) only when the cipher that encrypts it has a local address, both names are Service IDs, and both device IDs are from 1 to 127. Only these constructors set the local address: `session.NewCipherWithLocalAddress`, `session.NewCipherWithIdentityAndLocalAddress` and `session.NewCipherFromSessionWithLocalAddress`, all with a non-nil local address. The [session facade](../session-facade/api.md) sets it when both addresses are canonical Service IDs, and Sealed Sender always passes it. The deprecated `session.NewCipher`, `session.NewCipherWithIdentity` and `session.NewCipherFromSession` set none, so their messages carry no addresses.

On receipt, for compatibility with senders that do not bind addresses, a message without field 6 is accepted after its MAC is verified. The addresses are checked only when the message carries them. `SignalMessage.Addresses()` returns nil for such a message.

## Timestamps

```go
func TimestampFromEpochMillis(ms uint64) Timestamp
func TimestampFromTime(t time.Time) Timestamp
func (ts Timestamp) EpochMillis() uint64
func (ts Timestamp) Time() time.Time
func (ts Timestamp) AddMillis(ms uint64) Timestamp
func (ts Timestamp) SubMillis(ms uint64) Timestamp
```

## Kyber payload

```go
type KyberPreKeyID uint32

func NewKyberPayload(id KyberPreKeyID, ciphertext []byte) *KyberPayload
func (k *KyberPayload) PreKeyID() KyberPreKeyID
func (k *KyberPayload) Ciphertext() []byte
```

`NewKyberPayload` and `Ciphertext()` copy the ciphertext. The message constructors do not take a `KyberPayload`: pass the ID and the ciphertext to `NewPreKeySignalMessageWithKyber`.
