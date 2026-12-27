# Sesame: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Problem

A Signal session connects two devices. A user has several devices, and devices are added and removed over time. A sender must reach all current devices of a user, and must stop using old sessions, without losing messages that are still on their way.

## Shape

`pkg/sesame` implements the Sesame session management algorithm for the Signal Protocol. It coordinates the life of sessions across users and devices: creation, expiration, reconciliation with the device list of the server, and the choice of the session for each encrypt and decrypt operation.

`Manager` is the main entry point. The caller gives it a store and callbacks. The callbacks create sessions, encrypt, decrypt and send.

## Data model

The state is a hierarchy of three levels:

```
UserRecord (keyed by userID)
  |- IdentityKey
  |- Stale flag + timestamp
  |- DeviceRecord (keyed by deviceID)
       |- IdentityKey
       |- Stale flag + timestamp
       |- ActiveSession (at most one)
       |- InactiveSessions (ordered list, max 40 by default)
            |- SessionWrapper
                 |- Signal Protocol session record
                 |- IdentityKey
                 |- CreatedAt, LastSend, LastReceive timestamps
```

- A `UserRecord` holds all device records of one remote user.
- A `DeviceRecord` holds at most one active session and a list of inactive (previous) sessions.
- A `SessionWrapper` adds lifecycle timestamps to a [session record](../state-and-stores/architecture.md).

## Components

| Path | Responsibility |
|---|---|
| `pkg/sesame/manager.go` | `Manager`: `PrepForEncrypting`, `Send`, `SendWithServerLoop`, `Receive` |
| `pkg/sesame/store.go` | `Store` interface |
| `pkg/sesame/memory_store.go` | `MemoryStore`, the in-memory store |
| `pkg/sesame/config.go` | `Config`: limits, defaults, validation |
| `pkg/sesame/session_wrapper.go` | `SessionWrapper` with lifecycle timestamps |
| `pkg/sesame/device_record.go` | `DeviceRecord` with active and inactive sessions |
| `pkg/sesame/user_record.go` | `UserRecord` with device map and stale tracking |
| `pkg/sesame/errors.go` | Error types and sentinels |

## Data flow

To send, the manager makes sure that each device has a valid active session, and calls the encryption callback once per device. `SendWithServerLoop` also sends the result, applies the device list from the server, and repeats if there are new devices. The manager does not store the session state that the callback produces: the caller stores it, as [engineering](engineering.md#who-stores-the-encrypted-session) describes.

To receive, the manager tries the active session of the device and then its inactive sessions. It stores the record with the session that decrypted.

`Send` and `SendWithServerLoop` take a snapshot of the user record before they change it. If they fail partway, they restore the record from the snapshot. The restore can fail too, and then they return a `*RestoreError`. In that case the store can hold a partly changed record, and the caller must check it, and repair or delete it, before the next operation for that user.

The other operations take no snapshot. `PrepForEncrypting` can store a changed record before it returns an error.

## Trust boundaries

- The server controls the device list. It tells the manager which devices are old and which are new, and gives the identity keys of new devices.
- When the manager gets a changed identity key for a device that has a record, it discards all sessions of that user. It does not decide if the new key is trusted.
- The callbacks and the store belong to the caller and are trusted. The caller is responsible for storing the session state after encryption.

## What it does not do

- It does not encrypt or decrypt. The callbacks do this, for example with the [session cipher](../session-cipher/architecture.md).
- It does not fetch pre-key bundles or contact a server.
- It does not run maintenance by itself. The caller calls `CleanupExpired` periodically.
