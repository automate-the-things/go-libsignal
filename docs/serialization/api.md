# Serialization: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/serialize`.

```go
func NewProtobufSerializer() *Serializer
func NewJSONSerializer() *Serializer
func NewSerializer() *Serializer
```

- Use `NewProtobufSerializer` in production.
- Use `NewJSONSerializer` only for debugging and tests.
- `NewSerializer` returns an empty container. Set every field you need before you use it.

```go
type Serializer struct {
    SenderKeyRecord              groupRecord.SenderKeySerializer
    SenderKeyState               groupRecord.SenderKeyStateSerializer
    SignalMessage                protocol.SignalMessageSerializer
    PreKeySignalMessage          protocol.PreKeySignalMessageSerializer
    SenderKeyMessage             protocol.SenderKeyMessageSerializer
    SenderKeyDistributionMessage protocol.SenderKeyDistributionMessageSerializer
    SignedPreKeyRecord           record.SignedPreKeySerializer
    PreKeyRecord                 record.PreKeySerializer
    State                        record.StateSerializer
    Session                      record.SessionSerializer
}
```

`groupRecord` is `pkg/groups/state/record`, and `record` is `pkg/state/record`.

Each field holds one exported serializer type with `Serialize` and `Deserialize` methods. `NewProtobufSerializer` sets the `Protobuf...Serializer` types, such as `ProtobufSessionSerializer`, and `NewJSONSerializer` sets the `JSON...Serializer` types, such as `JSONSessionSerializer`. You can set one of these types in a field of your own `Serializer`. Note that the JSON type for the `SenderKeyRecord` field is `JSONSenderKeySessionSerializer`.

The error types are `*MessageDeserializeError`, `*ErrInvalidProtobufEncoding`, `*BoundsExceededError` and `*FieldLengthError`. They are described in [errors](engineering.md#errors).

The formats, bounds and errors are in [engineering.md](engineering.md).
