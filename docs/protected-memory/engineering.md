# Protected Memory: Engineering Notes

> **Status: REFERENCE** · Last verified: 2026-12-26
> How `pkg/util/crypto/secret` behaves over go-enclave. The API is described in
> [Key derivation and memory protection](../crypto/key-management.md).

## Read-only sources

`secret.New` and `secret.NewSecret32FromSlice` move their input: they copy it
into locked memory and wipe the source slice. A source on read-only pages cannot
be wiped, so go-enclave refuses it before allocating. The usual case is the view
that a frozen secret lends inside `WithBytes`.

The constructor then returns a nil secret and a `*secret.Error` that wraps
`enclave.ErrSourceReadOnly`:

```go
err := s.WithBytes(func(b []byte) error {
    _, err := secret.New(b) // b is read-only
    return err
})
errors.Is(err, enclave.ErrSourceReadOnly) // true
```

- The source is left as it was, and the secret that lent it stays usable.
- The result is the same with and without a `secret.SetAllocator` budget, and a
  refused call holds no reservation.
- To duplicate a secret, call `Clone`, which copies from locked memory to locked
  memory. To build one from part of a view, copy that part inside the callback
  and pass the copy, which the constructor wipes.
