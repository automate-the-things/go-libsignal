# State and stores: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Problem

Sessions, pre-keys and identity keys must survive a restart, and each application stores data in its own way. The library must keep the secrets in this data protected in memory.

## Shape

Two packages share the work:

- `pkg/state/record` defines what is stored: session records and pre-key records.
- `pkg/state/store` defines how the library reaches it: interfaces that the application implements.

A session record holds one current state and a list of archived states for a remote address:

```
record.Session (one per remote address)
  |- State (current)
  |    |- root key, identity keys, SPQR state
  |    |- sender chain
  |    |- receiver chains (up to 5)
  |         |- chain key
  |         |- skipped message keys (up to 2000)
  |- State (archived, up to 40)
```

Archived states make it possible to decrypt messages from an older session, for example when messages arrive out of order while a session is set up again.

## Components

| Path | Responsibility |
|---|---|
| `pkg/state/record/SessionRecord.go` | `Session`: current and archived states |
| `pkg/state/record/SessionState.go` | `State`: all key material of one session |
| `pkg/state/record/ChainState.go` | `Chain`: one ratchet chain |
| `pkg/state/record/SessionUsability.go` | Check if a session can be used to send |
| `pkg/state/record/PreKeyRecord.go` | One-time pre-key |
| `pkg/state/record/SignedPreKeyRecord.go` | Signed pre-key |
| `pkg/state/record/KyberPreKeyRecord.go` | Kyber-1024 pre-key |
| `pkg/state/store/*.go` | Store interfaces and store errors |

## Data flow

1. The [session cipher](../session-cipher/architecture.md) or the [builder](../session-setup/architecture.md) loads a record from a store.
2. It changes the record.
3. It gives the record back to the store. The store calls `Serialize()` and persists the bytes.

If the operation fails, step 3 does not happen, but the record from step 1 may have changed. A store therefore hands out a copy in step 1. In step 3 it keeps the record it is given or its own copy. Which of the two suits depends on the entry point; see [store contracts](engineering.md#sessions).

The serializer is separate from the record. See [serialization](../serialization/architecture.md).

## Trust boundaries

- In memory, the private keys that the library generates or loads from a record, the root keys, chain keys, message keys and the SPQR state are in locked memory.
- Serialized records contain these secrets in plain form. The store of the application must protect them at rest.
- The identity store decides which identity keys are trusted. The builder asks it before the key agreement. The cipher asks it before it stores the session and returns a result, if it has an identity store.

## What it does not do

- It does not include a persistent store.
- It does not encrypt serialized records.
- It does not lock. A store must be safe for concurrent use if the application uses it from several goroutines. The application must also run one operation at a time for each address.
- It does not store sender keys. That interface is in `pkg/groups/state/store`. See [sender key groups](../sender-key-groups/architecture.md).
