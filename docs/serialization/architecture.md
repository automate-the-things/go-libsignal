# Serialization: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Problem

Messages must have the byte format that other Signal implementations use. Records such as sessions and pre-keys must be stored as bytes and loaded again. Both kinds of input can be malformed.

## Shape

Each message or record type defines its own serializer interface, for example `protocol.SignalMessageSerializer` and `record.SessionSerializer`. The struct `serialize.Serializer` holds one implementation of each. The caller passes it to the ciphers and session builders, and can replace a field with another implementation.

There are two implementations:

- **Protobuf** (`NewProtobufSerializer`). It produces the Signal wire format and the storage format, and enforces bounds. Use it in production.
- **JSON** (`NewJSONSerializer`). It is for debugging and testing. It has no version byte and enforces no bounds.

## Components

| Path | Responsibility |
|---|---|
| `pkg/serialize/Serializer.go` | The container struct |
| `pkg/serialize/ProtobufSerializer.go` | The protobuf implementation |
| `pkg/serialize/JSONSerializer.go` | The JSON implementation |
| `pkg/serialize/secretcopy.go` | Copies secrets out of locked memory for encoding, and wipes the copies |
| `pkg/serialize/errors.go` | Error types |
| `pkg/proto/` | Protobuf schemas and generated code |

## Data flow

- **Write.** A domain type builds a plain structure. The serializer converts it to a protobuf message and marshals it.
- **Read.** The serializer unmarshals the bytes, checks required fields and bounds, and returns a structure. The domain type then does its own checks, such as the [message version](../message-types/engineering.md#versions).

## Trust boundaries

- Received messages are untrusted. The serializer checks length and required fields. It does not check a MAC or a signature.
- Stored records are untrusted for size. The serializer bounds the collections in a session record and the states in a sender key record.
- Serialized records contain private keys in the clear. The caller must protect them at rest.

## What it does not do

- It does not encrypt records.
- It does not check message versions. It only extracts them.
- It does not interpret the state of the post-quantum ratchet.
