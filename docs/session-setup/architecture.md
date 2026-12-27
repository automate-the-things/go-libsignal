# Session setup: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

Two devices must agree on secret keys before they can exchange messages. The recipient can be offline at that moment. An attacker who records the exchange today must not be able to open it later with a quantum computer.

## Shape

The recipient publishes a bundle of public pre-keys on a server. The sender fetches the bundle and computes a shared secret without contact with the recipient. The first messages carry the data that the recipient needs to compute the same secret. In this version the bundle must include a one-time pre-key: the recipient cannot set up a session from a message without one. See [the one-time pre-key lookup](engineering.md#the-one-time-pre-key-lookup).

The key agreement is PQXDH. It combines X25519 agreements with a Kyber-1024 encapsulation. The result starts the [Double Ratchet](../session-cipher/architecture.md) and the SPQR post-quantum ratchet. SPQR starts [without a Braid](../spqr/architecture.md#with-and-without-a-braid), so it adds no new post-quantum secret after setup.

`session.Builder` does the setup for one remote address, which is a name and a device ID:

- The sender calls `ProcessBundle` with the bundle.
- The receiver calls `Process` with the incoming `PreKeySignalMessage`. `Cipher.DecryptPreKeyMessage` does this for the caller.

## Components

| Path | Responsibility |
|---|---|
| `pkg/session/Session.go` | `Builder` and `DeferredActions` |
| `pkg/session/errors.go` | Error type and sentinels |
| `pkg/ratchet/Ratchet.go` | PQXDH for the sender and the receiver |
| `pkg/ratchet/SenderParameters.go`, `pkg/ratchet/ReceiverParameters.go` | Inputs of PQXDH |
| `pkg/keys/root/RootKey.go` | Derivation constants, root key |
| `pkg/keys/session/DerivedSecrets.go` | The three derived keys in locked memory |

## Data flow

1. The sender verifies the bundle and runs PQXDH. It stores the session and marks it as unacknowledged.
2. Each message that the sender encrypts is a `PreKeySignalMessage` until the first reply is decrypted.
3. The receiver runs PQXDH on a copy of its session record and changes no store.
4. The receiver decrypts the inner `SignalMessage`. Only then does it store the session, save the identity key and use up the pre-keys.

## Trust boundaries

- The bundle comes from a server and is untrusted. The builder verifies both pre-key signatures with the identity key in the bundle.
- The identity key itself is accepted or rejected by the identity store of the caller. See [state and stores](../state-and-stores/engineering.md#identity-keys).
- An incoming `PreKeySignalMessage` is untrusted until its inner message decrypts. This is why the side effects are deferred. The pre-keys stay in place after a message that does not decrypt only when the caller decrypts first: use `Cipher.DecryptPreKeyMessage`, or call `DeferredActions.Complete` only after the inner message decrypts.

## What it does not do

- It does not upload or fetch bundles.
- It does not generate, rotate or schedule pre-keys.
- It does not set up X3DH (version 3) sessions. PQXDH is mandatory.
