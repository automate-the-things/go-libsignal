# Protected memory: architecture

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

Go manages memory for the program. The runtime can leave old copies of a key on the heap, and the operating system can write a page to swap. A long-lived private key needs storage that stays in RAM, is not copied without need, and is erased when the program is done with it.

## Shape

The library uses two tools:

- **Locked memory** for keys that live longer than one function call. The `secret` package keeps them in enclaves from the public module `github.com/jeremyhahn/go-enclave`.
- **Wiping** for short-lived copies on the Go heap or stack. `crypto.Zeroize` and its array forms overwrite the bytes with zeros.

A secret in locked memory is never returned. The caller passes a callback, and the callback gets a view of the bytes for as long as it runs:

```go
err := s.WithBytes(func(b []byte) error {
    return useKey(b) // b is valid only inside this callback
})
```

## Why a callback

A method that returned the bytes would make an ordinary heap copy. The library could not find or wipe that copy later. With a callback the bytes stay in one place, and the code that uses the key is easy to find.

## Components

| Path | Responsibility |
|---|---|
| `pkg/util/crypto/zeroize.go` | Wiping of slices and arrays |
| `pkg/util/crypto/secret/secret.go` | `Secret`, a secret of any length |
| `pkg/util/crypto/secret/secret32.go` | `Secret32`, a secret of exactly 32 bytes |
| `pkg/util/crypto/secret/serialize.go` | Value and optional forms, and JSON |
| `pkg/util/crypto/secret/allocator.go` | A byte budget for the locked memory of `Secret` and `Secret32` values |
| `pkg/util/crypto/secret/errors.go` | The error type and its sentinels |
| `pkg/util/crypto/secret/secrettest` | Test helpers that compare secrets inside a borrow |

## Data flow

```
key bytes -> New (source is wiped) -> locked memory -> WithBytes(callback) -> Destroy (memory is wiped)
```

## Trust boundaries

- **The callback is trusted.** It must not keep the view after it returns. The type system cannot enforce this rule.
- **Swap.** Wiping alone does not stop the operating system from writing a page to swap. Locked memory does, through `mlock(2)`.
- **Input to a by-value constructor stays with the caller.** `NewSecret32` gets a copy of the array. The caller wipes its own.

## What it does not do

- It does not encrypt. The enclave holds the key as plaintext in locked memory. Guard pages and a canary protect it, and `Destroy` erases it.
- It does not persist secrets. JSON encoding writes the plaintext to the output, and the caller must protect that output.
- It does not raise the system limit on locked memory. See [System limits](engineering.md#system-limits).
