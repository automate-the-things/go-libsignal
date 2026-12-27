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

[Message backup](../message-backup/architecture.md) derives the same backup key and backup ID from the pool, and the message backup key from these two. The forward secrecy password is the password for [secure value recovery](../svr/architecture.md): the caller passes it to that API. No package of this module uses the SVR key; it is for the caller.

Every derivation uses its own HKDF label, so one derived key says nothing about the other keys from the same parent. A derivation cannot be reversed: a holder of the backup key cannot compute the pool or the SVR key.

## PIN hashing

A PIN has little entropy, so this package hashes it with a memory-hard function.

| Use | Function | Reason |
|---|---|---|
| Access to a remote secret | Argon2id, 16 MiB | the output splits into a local encryption key and an access key for the server |
| Local screen lock | Argon2i, 512 KiB | the hash is stored on the device in a self-describing string |

PINs are normalized first. A PIN of decimal digits only gives the same hash in ASCII digits and in the digits of another script; [engineering.md](engineering.md#pin-normalization) has the exact rules and an exception.

## Protection of key material

A `BackupKey` and each key returned as a `secret.Secret` are in guarded memory, and the caller must destroy them. Other values stay in ordinary memory, for example the pool itself, which is a Go string and cannot be zeroized, the forward secrecy token, and values that are public or are sent to a server.

## What it does not do

- It stores nothing and contacts no server.
- It does not limit PIN guesses. The enclave does that for a remote secret; the caller does it for the screen lock.
