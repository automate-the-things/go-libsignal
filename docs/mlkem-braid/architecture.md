# ML-KEM Braid: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Problem

A post-quantum ratchet needs a new shared secret from time to time. ML-KEM-768 can make one, but its public key is 1184 bytes and its ciphertext is 1088 bytes. That is too large to add to one message on a channel with limited bandwidth. Messages can also arrive late, out of order or not at all.

## Shape

The ML-KEM Braid is a sparse continuous key agreement (SCKA) protocol. It cuts one ML-KEM-768 exchange into 32-byte chunks and adds at most one chunk to each normal message. When a round is complete, each side gets the same output key. The [sparse post-quantum ratchet](../spqr/architecture.md) (SPQR) uses that key to move to a new epoch.

One round has these steps:

1. Alice makes a KEM key pair. She sends the header with a MAC, and then the encapsulation key vector.
2. Bob checks the header MAC and collects the vector. When he has all of it, he checks it against the header, encapsulates, and gets his output key. He sends `ct1`, and then `ct2` with a MAC.
3. Alice collects both parts, decapsulates and checks the MAC. She gets her output key.
4. The epoch goes up by one and the two sides change roles.

Alice and Bob are the names of the roles in the first round. After each round the side that received the ciphertext becomes the side that waits for a header.

## Why an erasure code

The encoder does not only cut the data. It treats the data as points on polynomials and can make more chunks than the data needs. Any set of enough different chunks rebuilds the message, in any order. A lost ciphertext chunk does not need its own repeat request: a later chunk takes its place.

## Two KEM implementations

ML-KEM gives a ciphertext in two parts. The first part depends only on the header. The second part needs the full vector.

- `IncrementalMLKEM768KEM` does the split encapsulation. It uses the internal incremental ML-KEM-768 code of the package. Its header matches the incremental API of the Rust reference. Prefer it for a Braid that stays in memory and is never read back from bytes. `DeserializeBraid` always attaches `MLKEM768IncrementalKEM`, so a Braid that is stored and read back, including the snapshot that the [Triple Ratchet](../triple-ratchet/architecture.md) restores after a failed `Decrypt`, must use `MLKEM768IncrementalKEM`.
- `MLKEM768IncrementalKEM` uses the standard library through the [KEM package](../kem/architecture.md). The standard library has no split encapsulation, so this type does all the work when the vector is complete. It is not compatible with the Rust wire format.

Both sides of a session must use the same one, because the headers differ.

## Components

| Path | Responsibility |
|---|---|
| `pkg/mlkembraid/braid.go` | The public type: start, send, receive |
| `pkg/mlkembraid/state.go` | The state machine |
| `pkg/mlkembraid/message.go` | Message types and the wire format |
| `pkg/mlkembraid/encoder.go`, `decoder.go` | Chunks |
| `pkg/mlkembraid/kem_interface.go` | The KEM interface and its two implementations |
| `pkg/mlkembraid/authenticator.go` | The ratcheted MAC and the output key derivation |
| `pkg/mlkembraid/params.go` | Sizes and labels |
| `pkg/mlkembraid/serialize.go` | The deprecated Go-only state format |
| `pkg/mlkembraid/proto_accessors.go` | State access for the SPQR state codec |
| `pkg/mlkembraid/errors.go` | The error types |
| `pkg/mlkembraid/internal/polynomial`, `internal/gf` | The erasure code and its field arithmetic |
| `pkg/mlkembraid/internal/incremental_mlkem768` | ML-KEM-768 with split encapsulation |

## Data flow

```
Alice                                         Bob
  Hdr:  header | MAC (3 chunks)       ----->  check MAC
  Ek:   key vector (36 chunks)        ----->  check vector, encapsulate, output key
  collect                             <-----  Ct1: first ciphertext part (30 chunks)
  Ct1Ack                              ----->
  decapsulate, check MAC, output key  <-----  Ct2: second part | MAC (5 chunks)
```

Each arrow is a series of normal messages in one direction. The Braid sends nothing by itself.

## Trust boundaries

- **Every message is untrusted.** The decoder checks the format, the epoch, the type and the chunk index.
- **The header and the ciphertext have a MAC.** The MAC key comes from the shared secret of the session and changes with each round. Bob does not encapsulate to a key from an unchecked header.
- **The key vector is bound to the header.** Bob rejects a vector that does not match the hash in the header.
- **Sizes have limits.** The decoder and the state readers bound what a peer or a stored state can make them hold.
- **Secrets are kept in locked memory between calls.** Output keys and MAC keys are `secret.Secret` values. See [protected memory](../protected-memory/architecture.md).

## What it does not do

- It does not encrypt messages or derive message keys. SPQR does that.
- It does not send messages. The caller puts each Braid message in a normal message.
- It does not resend header chunks or key vector chunks.
- It is not safe for concurrent use. The caller must serialize calls. A load, change, store cycle for one session does this.
