# SPQR: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Problem

The Double Ratchet uses elliptic curves (EC), and a quantum computer could break that part. Each message key therefore also needs post-quantum material. A full post-quantum exchange in each message would cost too much bandwidth.

## Shape

The sparse post-quantum ratchet (SPQR) runs next to the EC ratchet. It works in epochs:

- In one epoch, a symmetric chain gives one key for each message. Each direction has its own chain.
- A new epoch starts when a new post-quantum secret is ready. The [ML-KEM Braid](../mlkem-braid/architecture.md) makes that secret, spread over many messages.

The caller uses the SPQR message key as the HKDF salt when it derives the final message keys. The EC key is the input. Both contribute to the result.

## With and without a Braid

A state can carry a Braid or not.

- **With a Braid**, each message also carries one Braid message. When the Braid gives an output key, the ratchet moves to a new epoch. `InitialStateWithBraid` and `InitialStateWithBraidResolved` make such a state.
- **Chain only**, the ratchet derives keys from the chains of its current epoch. `InitialState` and `InitialStateWithParams` make such a state. `Send` and `Recv` do not change its epoch.

The sessions of `pkg/session` are chain only. After setup, they get no new post-quantum secret, so they have no post-quantum post-compromise security.

Both use the same wire format and the same state format.

## Why the state is bytes

`Send` and `Recv` take the serialized state and return a new one. They keep nothing in memory between calls. This fits a session store: load, change, store. When a call fails, it returns no new state, and the caller still has the old one.

The bytes use the `PqRatchetState` protobuf message of the Rust reference.

## Version negotiation

A peer can be too old for this ratchet. The state starts as pending and records a minimum version. `InitialStateWithBraidResolved` and `Init` skip this step and start at `VersionV1`. If the minimum is `VersionV0`, a peer without the ratchet turns it off. If the minimum is `VersionV1`, a message from such a peer is an error. `InitialState` and `InitialStateWithBraid` set the minimum to `VersionV1`, as the Rust library does.

## Components

| Path | Responsibility |
|---|---|
| `pkg/spqr/session_api.go` | `Send`, `Recv`, the initial states, the Braid operations |
| `pkg/spqr/spqr.go` | The ratchet: keys, epochs, skipped keys |
| `pkg/spqr/chain.go` | The chains of one epoch |
| `pkg/spqr/kdf.go` | The key derivation |
| `pkg/spqr/direction.go` | Direction, version, parameters, `CurrentVersionOf` |
| `pkg/spqr/wire.go` | Epoch numbers on the wire |
| `pkg/spqr/serialize.go`, `proto_codec.go` | The state format |
| `pkg/spqr/secretaccess.go` | Copies of a secret for the caller |
| `pkg/spqr/errors.go` | Most error types. The others are next to the code that returns them. |

## Data flow

```
stored state --> Send --> new state, PQ message, message key
stored state + PQ message --> Recv --> new state, message key

inside, with a Braid:
  Braid message --> Braid --> output key? --> new root key and chains
  chain key + counter --> message key and next chain key
```

## Trust boundaries

- **The PQ message is untrusted.** `Recv` checks its format. It has no MAC over the whole message. With a Braid, only the header and the ciphertext inside it carry one. The caller must therefore authenticate the whole message before it stores the new state.
- **A peer cannot force unlimited work or memory.** The forward jump and the number of skipped keys have limits. In a self-session the jump limit is `math.MaxUint32`, and `Params.MaxJump` and `Init` take the limit from the caller.
- **The stored state holds secrets.** It is plain bytes. The caller must protect it.
- **Root, chain and skipped keys are in locked memory** while a call runs. The returned message key, the serialized state and the shared secret of a pending state are ordinary memory. See [protected memory](../protected-memory/architecture.md).

## What it does not do

- It does not encrypt the payload. It gives a key.
- It does not replace the EC ratchet.
- It is not safe for concurrent use and has no locks. The load, change, store cycle of a session must run one call at a time.
