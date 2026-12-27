# Message types: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Problem

The protocol exchanges several kinds of messages. Each needs a fixed byte format that other Signal implementations can read. Each also needs its checks to run before a cipher uses the content.

## Shape

`pkg/protocol` defines one Go type for each message, plus the address types. The types do not encode protobuf themselves, with one exception: `DecryptionErrorMessage` is marshaled directly. For the others, the caller passes a serializer, which [serialization](../serialization/architecture.md) provides.

Each type has two kinds of constructor:

- **Received bytes** (`New...FromBytes`). It checks the version and the required fields.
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

Received bytes are untrusted. The parts of the package that check them are:

- The version nibble, against the accepted range.
- Required fields and key lengths.
- The MAC of a `SignalMessage`, and the addresses bound to it. The session cipher calls these checks.
- The signature of a `SenderKeyMessage`. The group cipher calls this check.

A `PlaintextContent` has no confidentiality, and nothing in the message authenticates it.

## What it does not do

- It does not encrypt or decrypt. The ciphers do that.
- It does not keep session state.
