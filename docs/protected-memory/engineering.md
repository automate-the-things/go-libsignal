# Protected memory: engineering

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The exported functions are in [api.md](api.md). This page holds the rules, limits and errors.

## Wiping

**File:** `pkg/util/crypto/zeroize.go`

`Zeroize`, `ZeroizeArray32` and `ZeroizeArray64` overwrite their input with zeros and then call `runtime.KeepAlive`. The stores remain because the memory is reachable from outside the function. `KeepAlive` keeps the buffer alive until the wipe is complete.

Put the wipe in a `defer` as soon as the sensitive value exists:

```go
privateKey := key.Serialize()
defer crypto.Zeroize(privateKey[:])

var random [64]byte
defer crypto.Zeroize(random[:])
```

The library uses this pattern for:

- private key copies taken for signing or key agreement
- random values for XEdDSA and VXEdDSA
- intermediate keys, such as the POLYVAL and AES keys of AES-GCM-SIV
- shared secrets, before they move into locked memory
- local `[32]byte` copies of key material, with `ZeroizeArray32`

Wiping does not protect a page from swap. Use `secret.Secret` or `secret.Secret32` for that.

## What the enclave provides

| Protection | Effect |
|---|---|
| `mlock` | The pages stay in RAM and are not written to swap |
| Guard pages | Pages before and after the memory detect an overflow |
| Canary | A known value detects corruption |
| Erase on destroy | `Destroy` overwrites the memory with zeros |

Every secret that is not empty uses at least one page.

## Secret

`Secret` holds a secret of any length.

- **`New` moves the data.** It puts the bytes in a frozen (read-only) enclave and wipes the source slice. If the source must survive, copy it first:

  ```go
  k := make([]byte, len(original))
  copy(k, original)
  s, err := secret.New(k)  // k is now zeros; original is untouched
  ```

- **`NewRandom`** returns random bytes in a frozen enclave. For a short time it holds two enclaves, so it needs room for both under a budget.
- **`NewEmpty`** returns a writable enclave filled with zeros. The caller fills it inside `WithBytes`.
- **`Destroy`** wipes and frees the memory. It can be called more than once and on a nil pointer. It panics if the enclave reports that the release failed.
- **`Size`** returns 0 for a secret that is destroyed or empty.
- **`Clone`** makes an independent copy in new, writable locked memory. For an empty or destroyed secret it returns `ErrSecretDestroyed`.
- **`EqualTo`** compares in constant time.

`New` with nil input returns `ErrNilInput`. With an empty slice it returns a `Secret` that holds no material.

## Secret32

`Secret32` holds exactly 32 bytes. That is the most common key size in the protocol: EC private keys, chain keys, root keys, shared secrets and HMAC keys.

- **`NewSecret32`** takes an array by value. The caller wipes its own array.
- **`NewSecret32FromSlice`** requires 32 bytes and then wipes the source slice. It does not wipe a slice of another length: the caller clears it.
- **`NewSecret32Random`** makes a random value.
- **`WithArray`** gives the callback a `*[32]byte`, for functions that take a fixed-size array.

The other methods behave as they do on `Secret`, with these differences: `Secret32` has no `Size`, and `Clone` and `EqualTo` panic on a nil `*Secret32`. A borrow of a nil `*Secret32` is described below.

## Rules for a borrow

`WithBytes` and `WithArray` lend the caller a view of the locked memory. The view is not a copy.

- **Lifetime.** The view is valid only while the callback runs.
- **No escape.** The callback must not keep the view or a part of it. It must not store it, return it, send it on a channel or capture it in a closure that lives longer. If a value must live longer, copy it inside the callback, and wipe the copy with `crypto.Zeroize` when done.
- **No write.** The memory can be read-only. Do not write to the view, and do not pass it to a function that wipes its input. Only a secret from `NewEmpty` or `Clone` can be written.
- **No re-entry.** The callback must not call a method on the same secret. A `Destroy` would deadlock on the enclave's lock. Another method would deadlock if a different goroutine waits to destroy the secret. A nested borrow of a different secret is allowed.
- **Errors.** The methods return the callback's error unchanged. If the enclave fails the borrow, they return its error. A destroyed secret does not run the callback and returns `ErrSecretDestroyed`. A nil callback returns `ErrNilInput`.
- **Empty secrets.** A nil `*Secret`, or one with no material, runs the callback with a nil slice. A nil `*Secret32` returns `ErrSecretDestroyed`.

## Read-only sources

`New` and `NewSecret32FromSlice` move their input, so they must be able to wipe it. A source on read-only pages cannot be wiped, and go-enclave refuses it before it allocates. The usual case is the view that a frozen secret lends inside `WithBytes`.

The constructor then returns a nil secret and a `*secret.Error` that wraps `enclave.ErrSourceReadOnly`:

```go
err := s.WithBytes(func(b []byte) error {
    _, err := secret.New(b) // b is read-only
    return err
})
errors.Is(err, enclave.ErrSourceReadOnly) // true
```

- The source is left as it was, and the secret that lent it stays usable.
- The result is the same with and without a `SetAllocator` budget, and a refused call holds no part of the budget.
- To duplicate a secret, call `Clone`, which copies from locked memory to locked memory. To build a secret from part of a view, copy that part inside the callback and pass the copy, which the constructor wipes.

## Values and JSON

A struct can hold a `Secret` by value. `NewValue` and `FromSecret` make that form. `NewOptional` returns a nil pointer and no error for empty input.

`Secret` implements `json.Marshaler` and `json.Unmarshaler`. The encoding is a base64 string, or `null` for an empty or destroyed secret. Tag the field with `json:",omitzero"` to leave out an empty one. The JSON output contains the plaintext, so protect and wipe that buffer.

## Budget

`SetAllocator(maxBytes)` sets a limit on the locked memory of the whole process. Call it one time, before the first secret is made. Without it, only the system limit applies. `Destroy` gives the bytes of a secret back to the budget.

## System limits

Linux limits locked memory for each process (`RLIMIT_MEMLOCK`). An application with many secrets at one time can need a higher limit. Set a bounded limit, and only for the account that runs the service. Locked pages cannot be swapped, so an unlimited process can pin all of the RAM of the host.

To size the limit:

1. Find the largest number of secrets that the service holds at one time. Measure it under peak load.
2. Multiply it by the locked size of one secret. This is at least one page, which is 4 KiB on most systems. `enclave.LockedSize` gives the value for a secret of a given length. Guard pages are not locked and do not count.
3. Add a margin for short peaks, and for other code in the process that locks memory.
4. Check that the host keeps enough RAM for everything else.

For example, 10,000 secrets of one 4 KiB page need about 40 MiB. A limit of 64 MiB leaves a margin.

For a service account `signal-app`, put this in `/etc/security/limits.conf`. The values are in KiB, and 65536 is 64 MiB:

```
signal-app  soft  memlock  65536
signal-app  hard  memlock  65536
```

This file applies to login sessions. For a systemd service, set the limit in the unit:

```
[Service]
User=signal-app
LimitMEMLOCK=64M
```

`ulimit -l` shows the limit of the current shell in KiB. To keep the library below the system limit, give `SetAllocator` a smaller budget. The test suite needs much more than a typical service: see [CONTRIBUTING.md](../../CONTRIBUTING.md#locked-memory-requirement-rlimit_memlock).

## Errors

The errors in this section are of type `*secret.Error`. `errors.Is` matches them by kind. `Unwrap` returns the enclave's error, if there is one. Other errors come back unchanged: those of a callback, of the enclave during a borrow, and of the JSON decoder. If `NewRandom` cannot release its temporary enclave, it returns a joined error.

| Sentinel | Condition |
|---|---|
| `ErrSecretDestroyed` | The secret was already destroyed, or `Clone` was called on an empty secret |
| `ErrNilInput` | `New` or `NewSecret32FromSlice` got nil data, or a borrow got a nil callback. `NewValue` and `NewOptional` accept nil |
| `ErrInvalidBudget` | `SetAllocator` got zero or a negative number |
| `ErrAllocatorAlreadySet` | `SetAllocator` was called a second time |
| `ErrAllocatorAfterAllocation` | `SetAllocator` was called after the first allocation |

Two kinds have no sentinel:

- **Wrong length.** `NewSecret32FromSlice` reports the expected and the actual length in the message.
- **Failed allocation.** The constructors return an error. They do not panic or exit. Match the cause: `enclave.ErrBudgetExhausted` if the budget is full, `enclave.ErrLockedMemoryUnavailable` if the kernel refused, `enclave.ErrSourceReadOnly` if the source is read-only (see [Read-only sources](#read-only-sources)).

## Tests

The tests are next to the code in `pkg/util/crypto/zeroize_test.go` and `pkg/util/crypto/secret/*_test.go`. Tests in other packages use `pkg/util/crypto/secret/secrettest`. Its helpers compare secrets inside a borrow and do not hand out the bytes.
