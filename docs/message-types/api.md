# Message types: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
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

## Check a SignalMessage

```go
func (s *SignalMessage) VerifyMac(messageVersion int, senderIdentityKey, receiverIdentityKey *identity.Key, macKey []byte) error
func (s *SignalMessage) VerifyMacWithAddresses(messageVersion int, senderIdentityKey, receiverIdentityKey *identity.Key, macKey []byte, sender, recipient *SignalAddress) error
```

The session cipher calls these. A program that uses the session cipher does not need to.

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

func NewSenderKeyName(groupID string, sender *SignalAddress) *SenderKeyName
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
