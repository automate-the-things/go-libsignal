# Triple ratchet: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Problem

The Double Ratchet gives forward secrecy with elliptic curves (EC). A quantum computer could break that part. A post-quantum (PQ) ratchet alone would rely on newer algorithms only. The Triple Ratchet combines both, so that a message key made from both parts stays protected while either one holds.

## Shape

The triple ratchet combines two ratchets:

- The **EC Double Ratchet**, which the caller supplies behind the `ECCipher` interface.
- The **[sparse post-quantum ratchet](../spqr/architecture.md) (SPQR)** key chains. The [ML-KEM Braid](../mlkem-braid/architecture.md) moves them to a new epoch when it produces an output key.

`KDFHybrid` derives the keys of each message that `Encrypt` makes from both ratchets. The result encrypts the message with AES-256-CBC and authenticates it with HMAC-SHA256.

The package is standalone. `session.Cipher` does not use it. It combines the Double Ratchet with `pkg/spqr` directly.

## Why the EC cipher gives only keys

`ECCipher` returns message keys and headers. It does not encrypt or decrypt, because the triple ratchet does that itself with the hybrid keys.

The EC cipher must also support a snapshot. `Decrypt` changes state before it can check the MAC. If the MAC check fails, the state must go back to what it was. Without this step, a message that fails the check could still move the EC receive chain forward for good. The constructors refuse an EC cipher that has no snapshot.

## Components

| Path | Responsibility |
|---|---|
| `pkg/tripleratchet/triple_ratchet.go` | State, `Encrypt`, `Decrypt`, snapshot, epochs, skipped keys |
| `pkg/tripleratchet/braid_snapshot.go` | Serializes and restores the Braid state for the snapshot |
| `pkg/tripleratchet/kdf.go` | The hybrid key derivation |
| `pkg/tripleratchet/composite_header.go` | The header that carries the EC, PQ and Braid parts |
| `pkg/tripleratchet/errors.go` | The error types |

## Data flow

```
EC ratchet  -> EC message key -.
                               +-> KDFHybrid -> cipher key | MAC key | IV
PQ ratchet  -> PQ message key -'
```

Every message also carries one Braid message in its header. The Braid needs no messages of its own.

## Trust boundaries

- **The composite message is untrusted.** The MAC is checked before the payload is decrypted.
- **State changes stay only when `Decrypt` succeeds.** An error after the first change restores the snapshot. This holds only for a ratchet made with `mlkembraid.NewMLKEM768IncrementalKEM()`: the restore always rebuilds the Braid with that KEM, so a ratchet made with another KEM implementation does not return to the state it had before the call. If the restore fails, `Decrypt` returns `ErrStateCorrupted`, and the caller must discard the session.
- **The skipped-key store has a limit.** A peer cannot make it grow without end.
- **Secrets are kept in locked memory between calls.** The root key, chain keys, message keys and hybrid keys are `secret.Secret` values. See [protected memory](../protected-memory/architecture.md).

## What it does not do

- It does not contain an EC Double Ratchet.
- It is not safe for concurrent use. As with SPQR and the Braid, the caller must serialize calls for one session.
- It does not decrypt a message from an earlier epoch after the epoch has advanced.
