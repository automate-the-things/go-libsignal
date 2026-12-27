# Message types: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

The protocol exchanges several kinds of messages. Each needs a fixed byte format that other Signal implementations can read. Each also needs its checks to run before a cipher uses the content.

## Shape

`pkg/protocol` defines one Go type for each message, plus the address types. The session and group messages do not encode protobuf themselves: the caller passes a serializer, which [serialization](../serialization/architecture.md) provides. `DecryptionErrorMessage` and `PlaintextContent` take no serializer. The package encodes them directly.

A type has up to two kinds of constructor:

- **Received bytes** (`New...FromBytes`, or `DeserializeDecryptionErrorMessage`). For the session and group messages, it checks the version and the required fields. For `PlaintextContent`, it checks the first byte.
- **Local data** (`New...`). It builds a message to send. Most of these do not check the version, like `new` in the Rust reference.

## Message kinds

| Type | Use |
|---|---|
| `SignalMessage` | A message in an established session |
| `PreKeySignalMessage` | The first messages of a session. It wraps a `SignalMessage` |
| `SenderKeyMessage` | A [group message](../sender-key-groups/architecture.md) |
| `SenderKeyDistributionMessage` | Gives a sender key to a group member |
| `PlaintextContent` | Content that is not encrypted |
| `DecryptionErrorMessage` | Tells the sender that a message did not decrypt, so that it can send again |

## Trust boundaries

Received bytes are untrusted. These are checked:

- The version nibble, against the accepted range.
- Required fields and key lengths.
- The MAC of a `SignalMessage`, and the addresses bound to it. The session cipher calls these checks.
- The signature of a `SenderKeyMessage`. The group cipher does this check. This package only returns the signed bytes and the signature.

A `PlaintextContent` has no confidentiality, and nothing in the message authenticates it.

## What it does not do

- It does not encrypt or decrypt. The ciphers do that.
- It does not keep session state.
