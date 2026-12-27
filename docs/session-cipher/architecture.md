# Session cipher: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Problem

Two devices with a shared session exchange many messages over an unreliable channel. Messages can be lost, repeated or out of order. A key that leaks must not open past messages, and must stop being useful for future messages.

## Shape

`session.Cipher` encrypts and decrypts messages for one remote address. It works on the session that is stored for that address, and stores the session again after each message.

Each message has its own key. The Double Ratchet produces these keys with two ratchets:

- **DH ratchet:** when the direction of the conversation changes, a new X25519 agreement gives a new root key and new chain keys.
- **Symmetric ratchet:** within one direction, HMAC-SHA256 derives the key of each message and the next chain key.

Together they give two properties:

- **Forward secrecy:** a compromised key cannot decrypt past messages.
- **Break-in recovery:** a compromised key cannot decrypt future messages after a DH ratchet step.

When the SPQR post-quantum ratchet (`pkg/spqr`) is active, its output is mixed into each message key. The session builder starts SPQR [without a Braid](../spqr/architecture.md#with-and-without-a-braid), so it adds no new post-quantum secret after setup.

## Components

| Path | Responsibility |
|---|---|
| `pkg/session/SessionCipher.go` | `Cipher`: encrypt, decrypt, fallback to old states |
| `pkg/session/errors.go` | Error type and sentinels |
| `pkg/keys/root/RootKey.go` | DH ratchet step |
| `pkg/keys/chain/ChainKey.go` | Symmetric ratchet and message key derivation |
| `pkg/keys/message/MessageKey.go` | Message keys |
| `pkg/keys/session` | Derived secrets and key pairs |
| `pkg/state/record` | [Session record](../state-and-stores/architecture.md) that the cipher reads and changes |

## Data flow

To encrypt, the cipher loads the session, derives a message key, encrypts, advances the sender chain, checks the identity and stores the session.

To decrypt, the cipher loads the session and works on a clone of its state. It moves the ratchets forward, verifies the MAC and decrypts. If this succeeds, the clone replaces the state in the loaded record, the identity is checked and the session is stored. If it fails, the clone is discarded. If the identity check fails, the session is not stored, but the loaded record has already changed. The store must therefore hand out a detached record; see [the store's record](engineering.md#the-stores-record).

## Trust boundaries

- The incoming message is untrusted. Its changes to the session take effect only after the MAC is verified and the message is decrypted.
- The identity store of the caller decides if a remote identity key is trusted. Without an identity store, the cipher checks no trust.
- The local and remote addresses come from the caller. When both are canonical service IDs and both device IDs are from 1 to 127, the sender writes them into the message (field 6), and they are covered by the MAC. Otherwise the message carries no addresses. See [address binding](../message-types/engineering.md#address-binding).
- A received message that carries no addresses (no field 6) is accepted after the MAC check alone, for compatibility with senders that do not bind addresses. The address comparison applies only to a message that carries them. See [engineering](engineering.md#one-state) for how to refuse a message without addresses.

## What it does not do

- It does not set up a session from a bundle. See [session setup](../session-setup/architecture.md).
- It does not lock. A `Cipher` is not safe for concurrent use, and callers must synchronize access for the same address.
- It does not manage the devices of a user. See [Sesame](../sesame/architecture.md).
- It does not encrypt to groups. See [sender key groups](../sender-key-groups/architecture.md).
