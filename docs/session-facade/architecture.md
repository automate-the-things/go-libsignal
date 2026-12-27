# Session facade: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Problem

To send one message, a caller of `pkg/session` creates a builder, creates a cipher, chooses the method for the message type and decides if addresses can be bound. An application repeats this for each message.

## Shape

`pkg/sessionmanagement` has one function to encrypt and one to decrypt any session message. Two more functions decrypt a message of a known type. Each call takes the addresses and stores, builds a cipher, and does one operation. The package keeps no state. It mirrors the module functions of the Rust `session_management`.

## Components

| Path | Responsibility |
|---|---|
| `pkg/sessionmanagement/sessionmanagement.go` | The four functions and the error type |
| `pkg/session` | [Session setup](../session-setup/architecture.md) and [session cipher](../session-cipher/architecture.md) that do the work |

## Data flow

- `MessageEncrypt` loads the session for the remote address and encrypts. The result is a `PreKeySignalMessage` while the session is unacknowledged, and a `SignalMessage` after that.
- `MessageDecrypt` looks at the Go type of the message and calls `MessageDecryptSignal` or `MessageDecryptPreKey`.
- `MessageDecryptPreKey` also sets up the session. On success it stores the session, saves the identity key, marks the Kyber pre-key as used and removes the one-time pre-key.

## Address binding

The facade turns on [address binding](../message-types/engineering.md#address-binding) only when both addresses are canonical service IDs, as reported by `protocol.IsCanonicalServiceIdAddress`. Otherwise it gives the cipher no local address, and messages are sent without addresses. The remote address is always used to find the session.

## Trust boundaries

The facade gives the identity store of the call to the cipher, which uses it for the [identity trust checks](../session-cipher/engineering.md#identity-trust-checks). Pass an identity store in every call. The facade does not refuse a nil identity store, and with one the cipher makes no identity trust check. The other checks are those of the cipher and the builder.

## What it does not do

- It does not process a pre-key bundle. Use [`Builder.ProcessBundle`](../session-setup/api.md#set-up-a-session-as-the-sender) before the first `MessageEncrypt`.
- It does not decrypt sender key messages. Use the [group cipher](../sender-key-groups/architecture.md).
- It does not lock. Synchronize calls for the same remote address.
