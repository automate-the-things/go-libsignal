# Sender key groups: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A group message goes to many devices. Encrypting it once for each pairwise session costs one ciphertext per device. The SenderKey protocol encrypts it once for the whole group.

## Shape

Each group member device has its own sender key. The device encrypts and signs its group messages with that key. It gives the key to the other members in a sender key distribution message, which must travel over a confidential channel such as a pairwise session.

A sender key session is unidirectional. It is used either to send or to receive, never both. A session belongs to one `(group ID, sender name, sender device ID)` tuple, held in `protocol.SenderKeyName`.

A 16-byte distribution ID (a UUID) identifies the distribution that a message belongs to.

## Components

| Path | Responsibility |
|---|---|
| `pkg/groups/GroupCipher.go` | Encrypts and decrypts group messages |
| `pkg/groups/GroupSessionBuilder.go` | Creates and processes distribution messages |
| `pkg/groups/errors.go`, `pkg/groups/ratchet/errors.go`, `pkg/groups/state/record/errors.go` | Error values and types |
| `pkg/groups/ratchet/SenderChainKey.go` | HMAC-SHA256 chain key ratchet |
| `pkg/groups/ratchet/SenderMessageKey.go` | Key derivation for one message with HKDF |
| `pkg/groups/state/record/SenderKeyRecord.go` | Record with several states and deduplication |
| `pkg/groups/state/record/SenderKeyState.go` | Chain key, signing key and message key buffer |
| `pkg/groups/state/store/SenderKeyStore.go` | Persistence interface, implemented by the caller |

The message types are in `pkg/protocol`. See [message types](../message-types/engineering.md).

## Data flow

1. The sender calls `Create`. It returns a distribution message with the key ID, the iteration, the chain key and the public signing key.
2. The caller sends the distribution message to each member device.
3. Each receiver calls `Process`, which adds a state to its record for that sender.
4. The sender calls `Encrypt`. It derives a message key from the chain key, encrypts and signs the message, advances the chain, and stores the record.
5. The receiver calls `Decrypt`. It finds the state, verifies the signature, gets the message key, decrypts the message, and stores the record.

## Trust boundaries

- Received messages are untrusted. `Decrypt` checks the version and the signature before it moves the chain.
- The store is trusted. It holds the chain keys and the private signing key.
- The channel that carries a distribution message must be confidential and authenticated. Everyone who has the message can read the sender's later messages.

## Security properties

- **Forward secrecy of the chain.** A chain key cannot be computed from a later one, because HMAC is one-way.
- **Message authentication.** Each message has an XEdDSA signature. A group member who does not hold the private signing key cannot forge a message from that sender.
- **Replay protection.** A used message key is removed from the buffer. A second message with the same iteration returns `ErrOldCounter`.
- **Bounded work and memory.** One message can skip at most 25,000 steps of the chain. A state buffers at most 2,000 message keys at runtime.

## What it does not do

- It does not manage group membership or rotate sender keys when members change.
- It does not send distribution messages.
- It does not use a MAC. The signature authenticates the message.
