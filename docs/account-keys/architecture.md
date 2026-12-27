# Account keys

> **Status: NORMATIVE** · Scope: the account entropy pool, the keys derived from it, and PIN hashing · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

An account has one root secret, the account entropy pool. `pkg/accountkeys` creates the pool, derives the keys that depend on it, and hashes the user's PIN. Parameters, HKDF labels and errors are in [engineering.md](engineering.md).

## Key hierarchy

```
account entropy pool (64 characters)
|-- SVR key (32 bytes)
`-- backup key (32 bytes)
    |-- backup ID, and EC key (per account)
    |-- local backup metadata key
    |-- media ID (per media name)
    |   |-- media encryption key
    |   `-- thumbnail transit encryption key
    `-- forward secrecy password and encryption key (per salt)
```

The backup ID and the message backup key are used by [message backup](../message-backup/architecture.md). The SVR key and the forward secrecy password are used by [secure value recovery](../svr/architecture.md).

Every derivation uses its own HKDF label, so one derived key says nothing about another. A derivation cannot be reversed: a holder of the backup key cannot compute the pool or the SVR key.

## PIN hashing

A PIN has little entropy, so each use of it runs a memory-hard function.

| Use | Function | Reason |
|---|---|---|
| Access to a remote secret | Argon2id, 16 MiB | the output splits into a local encryption key and an access key for the server |
| Local screen lock | Argon2i, 512 KiB | the hash is stored on the device in a self-describing string |

PINs are normalized first, so the same PIN typed with another keyboard or script gives the same hash.

## Protection of key material

Derived keys are returned in guarded memory (`secret.Secret`), and the caller must destroy them. Two things stay in ordinary memory: the pool itself, which is a Go string and cannot be zeroized, and values that are public or are sent to a server.

## What it does not do

- It stores nothing and contacts no server.
- It does not limit PIN guesses. The enclave does that for a remote secret; the caller does it for the screen lock.
