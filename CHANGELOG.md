# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **`Session.Destroy`** in `pkg/state/record` and **`SenderKey.Destroy`** in
  `pkg/groups/state/record` release the guarded memory of a record. Both are
  idempotent and safe on a nil record. Call one only on a record you own and
  will not use again. The library never releases a record a store handed out
  or was given. A store that hands out copies releases each copy at the next
  load for the same address or name, and releases the entry it replaces. The
  caller releases `DeferredActions.SessionRecord` when the store keeps its own
  copy. `sealed.SealedSenderDecryptWithKyber` and the pre-key path of
  `pkg/sessionmanagement` return no `DeferredActions`, so a store used with
  them keeps the record `StoreSession` receives. The store interface comments
  say which records a store releases and which kind of store suits which entry
  point. The README and the examples show such stores.

### Changed

- The library releases the guarded memory of the copies it makes itself. The
  session builder releases its copy of the session record when the copy is not
  passed on: after an identity error, a refused identity or a failed build.
  `Cipher.DecryptPreKeyMessage` releases that copy after a failed decryption.
  When `StoreSession` returns an error, the library takes it that the store
  kept nothing and releases only a record it made itself: the copy that
  `Builder.Process` made, which `Cipher.DecryptPreKeyMessage` passed to
  `StoreSession`. The record that `LoadSession` returned, which
  `Cipher.Encrypt`, `Cipher.Decrypt`, `Cipher.DecryptAndGetKey` and
  `Builder.ProcessBundle` pass, stays the store's, and after an error from
  `DeferredActions.Complete()` its record stays the caller's. A store that
  keeps the record it was given must not return an error from `StoreSession`. `GroupCipher.Encrypt` and
  `GroupCipher.Decrypt` release the sender message key they use, the chain
  keys they derive, and the chain key they replace.
- `Cipher.DecryptPreKeyMessage` returns its `DeferredActions`, with a nil
  plaintext, together with the error when `StoreSession` succeeded and
  `SaveIdentity`, `MarkKyberPreKeyUsed` or `RemovePreKey` failed. It returned
  nil actions there before, so a caller whose store keeps its own copy could
  not release the record passed to `StoreSession`; that caller now calls
  `Destroy()` on `DeferredActions.SessionRecord` in this case too. A caller
  whose store keeps the record it receives leaves it alone. Every other error
  still comes with nil actions.
- `GroupSessionBuilder.Create` and `GroupSessionBuilder.Process` release a
  sender key record they made for an unknown name when `StoreSenderKey`
  returns an error. A record that `LoadSenderKey` returned stays the store's,
  whether `StoreSenderKey` accepts it or not. The
  `examples/group-messaging` store releases a record `StoreSenderKey`
  received and did not hand out, such as that first record, at the next load
  for the name or in its new `close`, once even when it receives it twice.
  `Create` also releases the signing key it generated when generating the
  sender key then fails, and wipes its heap copy of the sender key once the
  new record holds it.
- **Breaking:** profile key credential requests and responses serialize to the
  documented 329 and 497 bytes, and create-call-link requests (97 bytes) and
  responses use the documented layout; bytes written by earlier releases are
  rejected (#34).
- `AES256GCMDecryption.VerifyTag` reports a wrong tag length as
  `InvalidTagLengthError` instead of `ErrInvalidNonceLength` (#34).

### Deprecated

- `attest.PostQuantumUnsupportedError`: nothing returns it (#34).

### Fixed

- PINs written in adjacent Unicode digit sets, such as mathematical digits,
  normalize to the right ASCII digits (#34).
- `kem` and `sesame` errors match `ErrKeyTypeMismatch`,
  `ErrGuardedKeyDestroyed` and `ErrRestoreFailed` with `errors.Is` (#34).
- A zero-knowledge issuance builder or presentation verifier can be used more
  than once (#34).
- `Scrambler.ReplaceServiceID` leaves a nil UUID with a type byte unchanged (#34).
- The default logger is safe for concurrent use (#34).

### Security

- Bumped `golang.org/x/net` from v0.62.0 to v0.64.0 in the `tools/` module
  (indirect, via gosec and staticcheck) to clear vulnerability scan findings.
- The main module now requires Go 1.27.5 (from 1.27.4) to clear vulnerability
  scan findings. The `tools/` module requires Go 1.27.5 too (from 1.27.1).

## [0.3.2-alpha] - 2026-11-13

This release has breaking API changes in the `secret` package and in the
packages that return key material.

### Added

- **`Secret.WithBytes`, `Secret32.WithBytes` and `Secret32.WithArray`** lend a
  view of the locked memory to a callback. The view is valid only while the
  callback runs. The callback must not keep the view or call a method on the
  same secret. A destroyed secret returns `secret.ErrSecretDestroyed`, and a
  `Secret` with no material lends a nil slice.
- **`pkg/util/crypto/secret/secrettest`** has test helpers that compare secrets
  inside `WithBytes`, such as `Equal`, `SameAs` and `Zeroed`.
- `SenderKeyDistributionMessage.Release`,
  `protocol.NewSenderKeyDistributionMessageFromSecret` and
  `SenderChainKey.SeedSecret` in `pkg/groups/ratchet`.
- Errors for missing key material: `accountkeys.ErrInvalidBackupKey`,
  `chain.ErrEmptyChainKey`, `chain.ErrEmptySeed`, `chain.ErrDestroyedChainKey`,
  `root.ErrEmptyRootKey`, `sealed.ErrEmptyKeyMaterial` and `ErrEmptyChainKey` in
  `pkg/groups/ratchet`.

### Changed

- **Breaking: call `Release` on every `SenderKeyDistributionMessage`** that you
  build or parse, when you no longer need it. This includes the message that
  `SessionBuilder.Create` in `pkg/groups` returns. The message holds its chain
  key in locked memory, which the garbage collector does not free. After
  `Release`, `ChainKey` returns nil and `Serialize` fails.
- **Breaking: these accessors return a copy, not a view into locked memory.**
  The caller owns the copy and should wipe it after use.
  - `chain.Key.Key` and `root.Key.Bytes`
  - `CipherKey`, `MacKey`, `Iv` and `SeedMaterial` of `message.Keys`
  - `RootKey`, `ChainKey` and `InitialPQRKey` of `DerivedSecrets` in
    `pkg/keys/session`
  - `SenderChainKey.Seed`, and `Iv`, `CipherKey` and `Seed` of
    `SenderMessageKey`, in `pkg/groups/ratchet`
  - `kem.GuardedSecretKey.Data` and `kem.GuardedSharedSecret.Bytes`
  - `SenderKeyDistributionMessage.ChainKey`
  - `State.PqRatchetState` in `pkg/state/record`
  - the `Proto*` accessors of `pkg/mlkembraid` that return key material
- `Secret.Destroy` panics if the locked memory cannot be released correctly.
- Functions that derive from a key return an error when the key is missing or
  empty. This applies to `accountkeys`, `backup`, `groups/ratchet`,
  `keys/chain`, `keys/root`, `mlkembraid` and `sealed`. `chain.Key.BaseMaterial`
  has no error result and panics.
- `svr.NewOPRFBackup4` and `svr.NewRestore1` return `svr.ErrEmptyPIN` for an
  empty password.
- `ecc.CalculateSignature`, `ecc.CalculateSignatureWithRandomness` and
  `ecc.VXEdDSASign` return `ecc.ErrGuardedKeyDestroyed` for a destroyed guarded
  key and `ecc.ErrNilPrivateKey` for a nil key.
- `github.com/jeremyhahn/go-enclave` v0.3.0-alpha → v0.11.1-alpha. The module
  now requires Go 1.27.4, and `golang.org/x/sys` is v0.49.0.
- The CI workflows changed. This has no effect on the module.

### Removed

- **Breaking: `Secret.Bytes`, `Secret.BytesOrNil`, `Secret32.Bytes`,
  `Secret32.Array` and `Secret32.Ptr`.** Use `Secret.WithBytes`,
  `Secret32.WithBytes` or `Secret32.WithArray`, and copy inside the callback what
  must outlive it.

### Security

- Bumped `golang.org/x/net` to v0.62.0 in the `tools/` module (indirect, via
  gosec and staticcheck). The first step, v0.60.0, was for HIGH CVE-2026-78669.

## [0.3.1-alpha] - 2026-11-07

No changes. This tag is the same commit as 0.3.0-alpha.

## [0.3.0-alpha] - 2026-10-09

### Added

- **`secret.SetAllocator(maxBytes)` bounds the locked memory the `secret`
  package holds** (#41). `RLIMIT_MEMLOCK` is shared by the whole process, so
  one path that allocates without bound can starve every other. `SetAllocator`
  installs a go-enclave `Allocator` that every `Secret` and `Secret32`
  constructor then admits against, and `Destroy` returns a secret's
  reservation. The budget is in locked bytes and every secret costs at least
  one whole page. It must be called before the package's first locked
  allocation and takes effect once per process; without it the package stays
  unbudgeted, limited only by `RLIMIT_MEMLOCK`. It fails closed, leaving the
  package as it was, with the typed `secret.ErrInvalidBudget` for a
  non-positive budget, `secret.ErrAllocatorAfterAllocation` if a secret was
  already allocated unbudgeted, and `secret.ErrAllocatorAlreadySet` on any call
  after the first valid one. An allocation the budget refuses returns
  `ErrSecretAlloc`, and `secret.Error` now has an `Unwrap` so
  `errors.Is(err, enclave.ErrBudgetExhausted)` (or
  `enclave.ErrLockedMemoryUnavailable` for a kernel refusal) matches.
  `NewRandom` briefly holds two reservations, the scratch region and the frozen
  one, and needs room for both. The `pkg/util/crypto/secret` coverage floor
  rises from 88% to 95%, since a tiny budget now drives the
  allocation-failure branches deterministically.
- **`make release-alpha VERSION=vX.Y.Z-alpha`** cuts a signed alpha tag from
  `main` and pushes it to the development remote only (#39). It is the release-alpha template
  v2.4.0, vendored unchanged under `make/` (`release-alpha.mk`,
  `release-common.mk`, `release.mk`, `release-candidate.mk`), with
  `make test-release-alpha` running the template's regression test
  (`make/testdata/release-alpha-tests.sh`) against a throwaway bare remote. The
  recipe refuses to run until `CHANGELOG.md` has a heading for the version. It
  replaces the previous inline `release-alpha` target, which bumped `VERSION`
  and tagged without a guard.
- **`tools/`, a separate Go module that pins gosec and staticcheck** (#59, #64).
  Both are built from one committed module, so they share one
  `golang.org/x/tools` (v0.51.0). Each tool's own release is built against an
  x/tools whose export-data reader lags the toolchain — gosec v2.29.0 on
  x/tools v0.49.0 fails every package under Go 1.27.2 with "export data
  version 5 is greater than maximum supported version 4". `make gosec` now
  installs gosec v2.29.0 to the repo-local `.tools/bin` and verifies the
  version and the x/tools version from the build info embedded in the binary,
  failing rather than scanning with another build. `make staticcheck`
  (v0.8.1) builds from the same module. The module is separate from the root
  module, so none of it enters the package graph, and it is not a releasable
  submodule. `make staticcheck-latest`, the CI discovery gate, now builds the
  latest staticcheck against the latest x/tools in a throwaway module.
- **`docs/README.md`, the documentation status banners and
  `.serena/project.yml`** (#56). `docs/README.md` indexes the documents under
  `docs/`; each document now opens with a `Status: REFERENCE` banner and its
  last-verified date; `.serena/project.yml` is the project's Serena
  configuration (Go, UTF-8).

### Changed

- **Go is now 1.27.2** (#59, #60, #64) in `go.mod`, every CI workflow and the
  interop test image.
- `make build` reads the tree's version into `BUILD_VERSION` instead of
  `VERSION`. A Makefile definition of `VERSION` shadows the
  `VERSION=vX.Y.Z-alpha` that `make release-alpha` takes on the command line.
- `golang.org/x/crypto` v0.52.0 → v0.55.0 (CVE-2026-56854, #47);
  `golang.org/x/text` v0.39.0 → v0.41.0 and `golang.org/x/sys` v0.45.0 →
  v0.47.0 ride along.
- CI workflow churn since 0.2.0-alpha (ci-template v1.15 parallel jobs, and
  review, automerge and task workflows added and later removed) is
  configuration only and changes nothing in the module.
- **`make lint` runs actionlint, and the trivy targets fail closed** (#58).
  `make lint` (and the CI Lint job, through `make actionlint`) validates the
  workflows with actionlint v1.7.12, pinned like golangci-lint. `make trivy`
  and `make trivy-image` now exit non-zero with an install hint when trivy is
  missing, instead of printing a skip and passing, so `make security` can no
  longer pass vacuously.
- **CI tool pins moved to the upstream latest** (#53):
  golangci-lint v2.12.2 → v2.14.0 (Makefile and the
  CI Lint job), Go 1.26.x → 1.27.1 (`go.mod`, workflows, devcontainer, interop
  Dockerfile; superseded by 1.27.2, see the first Changed entry above). staticcheck stays at v0.8.1 (2026.2.1), already the latest.

### Security

- **The locked-memory backend is now `github.com/jeremyhahn/go-enclave`**,
  replacing `github.com/awnumar/memguard`.
  Reaching `RLIMIT_MEMLOCK` now returns a typed `ErrSecretAlloc` from the
  failing allocation instead of memguard's process-wide `Purge`, which
  destroyed every live locked buffer in the process on its way out. The
  `secret` package no longer encrypts anything at rest, so memguard's
  non-approved NaCl secretbox / BLAKE2b enclave encryption leaves the FIPS
  dependency graph entirely, and the static audit reclassifies accordingly.
  `secret.Secret`'s public API is otherwise unchanged, and `secret.New` /
  `NewRandom` produce frozen read-only secrets as before.
- The ML-KEM-768 decapsulation-key seed copy in `mlkembraid`'s `Decaps` is now
  bounded by `defer sk.Zeroize()` rather than resident until the GC reclaims
  the page. Whole-lifetime locked storage is unreachable there because
  `crypto/mlkem.NewDecapsulationKey768`, the FIPS module's implementation,
  expands the seed on its own heap, so bounding
  the copy is the mitigation the boundary leaves. A mutation-verified source
  assertion pins the defer.
- The group-messaging (sender key) persisted structures now cross the storage
  boundary in locked memory: the signing private key
  (`SenderKeyStateStructure.SigningKeyPrivate`), the sender chain key
  (`SenderChainKeyStructure.ChainKey`), and each sender message key's IV,
  cipher key and seed. These were the same exposure as the 1:1 structures
  below, on the group side. The signing key is the notable one: unlike a chain
  or message key it is long-lived, authenticating every `SenderKeyMessage` in
  the group. Decoding a sender key state now also releases everything it has
  already guarded when a later step fails, so malformed state cannot strand
  mlock'd pages.
- Persisted chain keys and message keys now cross the storage boundary in
  locked memory. `chain.KeyStructure.Key` and the four secret
  fields of `message.KeysStructure` (`CipherKey`, `MacKey`, `IV`,
  `SeedMaterial`) were the last families on the persisted-state path still
  held as plain `[]byte`; the 0.2.0-alpha conversion did not cover them. The live
  objects behind them were already guarded and the structures were zeroized
  after serialization, so the exposure was the serialization window rather
  than a key resident for a session's lifetime — but a plain heap page can be
  swapped out or captured in a core dump, which zeroizing it afterwards does
  not undo. Material now moves guarded-to-guarded in both directions and never
  touches the Go heap.
- `secret.Secret.Clone` copies guarded buffer to guarded buffer. It used to
  allocate an ordinary `[]byte`, copy the plaintext into it and hand that to
  `secret.New`, so **every** cloned secret — not only the ones added here —
  spent the length of the call on a swappable, core-dumpable page. Zeroizing
  such a slice afterwards undoes neither exposure. `Secret32.Clone` inherits
  the fix. Guarded by a test that measures heap growth while cloning a 1 MiB
  secret, since independence and equality assertions cannot see the difference.
- Deserializing a chain releases everything it has already guarded when a
  later step fails, so malformed persisted or wire-supplied state cannot
  strand mlock'd pages. Covered by a locked-memory regression test.

### Changed

- **Breaking:** `secret.Secret.Seal`, `secret.OpenEnclave`, the exported
  `secret.Enclave` type, and `secret.Secret.Freeze` / `Melt` are removed. They
  were memguard-specific: `Seal` / `OpenEnclave` / `Enclave` provided at-rest
  encryption go-enclave does not, and had no production callers; and secrets
  from `New` / `NewRandom` are frozen read-only by construction, so a separate
  `Freeze` / `Melt` toggle no longer applies.
- **Breaking:** `ratchet.NewSenderChainKeyFromStruct`,
  `ratchet.NewStructFromSenderChainKey`, `ratchet.NewSenderMessageKeyFromStruct`
  and `ratchet.NewStructFromSenderMessageKey` return `(T, error)` instead of
  `T`, and reject an absent sender chain key with the typed
  `*ratchet.MissingKeyError` rather than panicking out of a locked-memory
  allocation on input an attacker can supply.
- `ecc.GuardPrivateKey` replaces the unexported helper that was duplicated
  between the 1:1 and group record layers. It lives in `pkg/ecc` because both
  need exactly this conversion and neither package can import the other.
- **Breaking:** `chain.NewKeyFromStruct`, `chain.NewStructFromKey`,
  `message.NewKeysFromStruct` and `message.NewStructFromKeys` return
  `(T, error)` instead of `T`. Moving guarded material can fail, and these
  constructors previously had nowhere to say so — a structure carrying no
  chain key panicked out of a locked-memory allocation on input an attacker
  could supply. They now return the typed `*chain.MissingKeyError` /
  `*message.MissingKeyError` and fail closed.
- `parseIntelRootKey` and `parseAttestKey` build the DCAP public key with
  `ecdsa.ParseUncompressedPublicKey` instead of validating the point through
  `crypto/ecdh` and then reassembling it from `big.Int` coordinates. Go 1.26
  deprecated `ecdsa.PublicKey.X`/`.Y` because reassembling a key that way can
  produce an invalid key and because `big.Int` methods are not suitable for
  operating on cryptographic values. The parser accepts the same encoding and
  performs the same on-curve and point-at-infinity checks, so accepted and
  rejected inputs are unchanged (`pkg/attest`).
- `checkMP4BoxDepth` looks the box type up directly in `containerBoxTypes`
  rather than materialising a string first, which the compiler lowers to an
  allocation-free map lookup (`pkg/media`).
- The declared Go toolchain is 1.26.7, the latest 1.26.x, in `go.mod`, every CI
  workflow and the interop test image. This is routine currency rather than a
  fix: `govulncheck` is clean against the go1.26.6 standard library.

### Fixed

- The pinned `golangci-lint` is installed to and executed from the repo-local
  `.tools/bin` instead of the shared `$(GOBIN)`. `make lint` verified the
  version of whatever `PATH` resolved and installed into a directory other
  projects on the same machine also write to, so the pin held only until the
  next install there, and this repo's install changed what those projects ran.
  An overwritten pin can pick up v2.13.1, whose nilness pass panics on this
  tree and turns the gate red with zero findings. Same defect, and now the same
  remedy, as the `staticcheck` pin.
- `make lint-pin-selftest` asserts the three properties that make the race
  impossible — the recipe executes the pinned path, that path lies outside
  `$(GOBIN)`, and the install writes there rather than to `$(GOBIN)` — plus
  that CI's `golangci-lint-action` pins the same version, since CI runs the
  action rather than `make lint` and a drifted pin makes local runs and the
  gate disagree about what counts as a finding. It shares its implementation
  with `staticcheck-selftest` through one `assert_pinned` macro, so a third
  pinned tool costs two lines rather than a copy. Both run in CI's Lint job.
- `pkg/session`'s four `TestProptest_*` cases move behind a `proptest` build
  tag with their own `make test-proptest` target and their own CI job. They
  were 167s of that package's 213s — 79% of it — which left the 900s
  per-binary cap only 4.4x above a run time measured varying 2.9x–8.7x, so
  their timeout could fail the whole `Test` job with no other test in the
  package at fault.
  `make test` drops to 46s for that package, taking the margin to roughly 19x.
  The target carries its own `PROPTEST_TIMEOUT` (2400s) rather than inheriting
  the shared 900s — a separate job that still times out would only be a
  smaller blast radius for the same failure — and sits below the job's
  45-minute cap so Go's timeout fires first and names the package.
  `GOTEST_TIMEOUT` is deliberately unchanged: it governs every suite including
  the FIPS gate, and a Go timeout names the package and dumps goroutines where
  a job timeout reports nothing. The property tests still run on every PR, and
  `make test-proptest` fails if fewer of them run than the source declares, so
  the job cannot pass by testing nothing. Coverage is unaffected (90.4% before
  and after): these are differential tests over paths the unit tests already
  cover.
- `make staticcheck` compares the installed analyser's **version** instead of
  testing that some staticcheck exists, pinned via `STATICCHECK_VERSION`
  (v0.8.1). It is the same defect fixed for golangci-lint, on the tool that
  actually reports the SA findings (`SA1019`, `SA6001`): `$(GOBIN)` is shared
  between projects on a machine, so a presence test ran whatever was installed
  there last. Pinned for reproducibility
  rather than to dodge a bad release: CI's Security Scan job deliberately keeps
  `@latest` on a clean runner, because discovering new SA findings is its job.
  When CI reports one a local run missed, bump the pin. The pinned analyser is
  installed to a repo-local `.tools/bin` rather than the shared `$(GOBIN)`, and
  verified and executed in one shell against that path — a check in one recipe
  line and a bare `staticcheck` in the next is a time-of-check/time-of-use race
  on a directory other projects write to. CI's Security Scan calls a separate
  `make staticcheck-latest`, because a workflow that installs `@latest` and then
  calls the *pinned* target silently gets the pin, reporting success on the very
  version the discovery gate exists to improve on.
- `make lint` retries the `parallel golangci-lint is running` lock error rather
  than reporting it as a finding. golangci-lint takes a machine-wide lock, so a
  concurrent run exits 3 with a message that reads exactly like a lint failure,
  and `make ci` includes the target. Only that signature is retried; a real finding
  still fails on the first attempt. The loop lives in its own `_lint-retry`
  target invoking `$(LINT_CMD)`, so `make lint-retry-selftest` can drive it with
  a stub linter and assert the whole contract: a lock error is retried and
  recovers, a genuine finding runs exactly once and keeps its status and output,
  and a persistent lock stops after `LINT_RETRY_MAX` attempts with a nonzero
  status — including when the linter itself exited 0, which the loop previously
  would have passed through as success. The stub is named through `$(LINT_CMD)`
  rather than planted on `PATH`, because the Makefile prepends `$(GOBIN)` to
  `PATH` for every recipe and a PATH-planted stub is unreachable — the trap that
  made an earlier `staticcheck` self-test pass against a deliberately broken
  recipe. `staticcheck-selftest` and `lint-retry-selftest` both now run in CI's
  Lint job; neither was gated anywhere before, and an ungated self-test only
  protects the developer who remembers to run it.

- `make coverage` fails when a package does not run to completion. The
  per-package loop discarded `go test`'s stderr and ignored its exit status, so
  a package that failed, panicked or timed out contributed nothing and the run
  moved on in silence. Because a failing test still writes its coverage
  profile, the aggregate stayed well-formed and the threshold gate added in
  #13 passed it honestly — a different hole from the one #13 closed, and both
  were real. Measured on this tree before the fix: with one package
  deliberately failing, `make coverage` exited 0 and reported the same 90.4% as
  a clean run. `go list ./...` failing is now fatal for the same reason. The
  loop moved into `_coverage-collect`, parameterised the way `_coverage-gate`
  already was, so `coverage-loop-selftest` exercises the real recipe rather
  than a copy of it; CI runs it next to the existing gate self-test.
- The same loop now checks that each package's profile was actually appended to
  the aggregate, and that the temporary is removed afterwards. An unchecked
  append could drop a package while leaving the aggregate syntactically valid —
  the identical silent contribution loss, arrived at from the write side rather
  than the test side — and a temporary that outlived its package would be
  counted again by the next package whose tests write no profile.
- The 138 generated `test-*`, `coverage-*` and `bench-*` targets are `.PHONY`,
  as is `bench`. `bench` was not, and a `bench/` directory exists, so
  `make bench` matched the directory and reported `'bench' is up to date`
  while running no benchmarks at all.
- `make help` advertises the real generated target names. It listed
  `make test-PACKAGE`, which reads as `make test-cipher`; the targets are named
  for the package path, so the real name is `make test-pkg/cipher`. Same for
  the `coverage-` and `bench-` families and the comments above each.
- `sortedEpochs`'s insertion sort is measured deterministically. Its shift loop
  runs only when Go's randomised map iteration order happens to hand it
  unsorted keys, so the function's coverage varied between runs on identical
  source — measured at 81.8% in 1 run of 12 on go1.26.6, 100% otherwise — and
  moved the repository total between 90.4% and 90.5% at random. The sort moved
  into `insertionSortEpochs`, which takes a slice and can therefore be tested
  on input the test chooses; the existing map-level tests keep covering the
  collection contract (`pkg/spqr`).
- The Lint job pins golangci-lint at v2.12.2. It previously took `latest`,
  which moved to v2.13.0 — that release ships a staticcheck whose nilness pass
  panics. `make lint` takes the pin from the same `GOLANGCI_LINT_VERSION`
  variable, and now compares the installed linter's **version** rather than
  testing that some golangci-lint exists: a binary of the wrong version answers
  a presence test perfectly well, which is how a local run could disagree with
  CI. It installs the pin on mismatch and fails rather than linting with a
  version CI does not run. The Security Scan job still installs staticcheck at
  `@latest`, so new SA findings remain visible while the pin holds.

## [0.2.0-alpha] - 2026-08-19

MINOR rather than PATCH: this release changes five exported signatures. Pre-1.0,
breakage lives in MINOR. See
**Changed** for the `Breaking` entries before upgrading.

### Security

- Persisted key material now crosses the storage boundary in memguard-protected
  memory instead of on the Go heap: session state (root key, chain and ratchet
  private keys, pending key exchange — including the long-term identity private
  key — and serialized SPQR state), pre-key, signed pre-key and Kyber pre-key
  records, the SVR v4 backup/restore entropy and backup secret, and the media
  root backup key (`pkg/state/record`, `pkg/svr`, `pkg/backup`).
- The live representations that outlive the storage boundary are guarded too:
  `record.KyberPreKey` holds a `kem.GuardedKeyPair` and `record.State` holds its
  SPQR ratchet state in a `secret.Secret`, so deserialization no longer moves
  either back onto the heap.
- A deserialization that fails part-way through now releases the guarded
  buffers it had already allocated. `NewChainFromStructure`,
  `NewPendingKeyExchangeFromStruct`, `NewStateFromStructure` and
  `NewSessionFromStructure` previously abandoned the well formed components of
  a malformed persisted record; because memguard registers no finalizer, those
  buffers stayed mlock'd for the life of the process, so a peer able to supply
  malformed records could drain the process's `RLIMIT_MEMLOCK` allowance
  (`pkg/state/record`).
- A decrypt that fails now releases the working clone it rolls back to, and
  the message keys it had taken out of that clone. Every failed decryption —
  a replay, a corrupted ciphertext — previously stranded a whole session
  state's worth of locked buffers, so any peer could drain the process's
  `RLIMIT_MEMLOCK` allowance one message at a time (`pkg/session`,
  `record.State.DiscardClone`). `record.Session.Copy` likewise releases the
  clones it made when a later one fails.
- A decrypt that succeeds now releases the material the commit supersedes, via
  the new `record.State.CommitClone`. Sending and receiving a message no longer
  accumulate locked memory at all: the session state destroys the chain key,
  sender chain, root key and evicted receiver chain each ratchet step replaces;
  `RemoveMessageKeys` destroys the entry it takes out of the chain rather than
  returning a copy and dropping the original; and the chain-key copies handed
  out by `SenderChainKey`/`ReceiverChainKey`, together with message keys derived
  before authentication, are released on the paths that do not consume them
  (`pkg/session`, `pkg/state/record`).
- Archiving a session releases the state it evicts. `record.Session.PromoteState`
  drops the oldest archived state once the archive is full, and that state owns
  a root key, PQ ratchet state, chain keys, ratchet private keys and message
  keys — a peer that establishes sessions could strand all of it, one archive
  eviction per session (`pkg/state/record`).
- A successful backup read hands the media root backup key to the caller in
  guarded memory, so `backup.ValidatedReadResult` now owns it and has a
  `Destroy`. Without one, every validated remote backup left its key locked for
  the life of the process (`pkg/backup`).

### Changed

- **Breaking** — `backup.ValidatedReadResult.Info` is a `*BackupInfoRaw`, so
  copying a result cannot produce two apparent owners of the same guarded
  buffer, and the result must be `Destroy`ed once the caller is done with it.
- `record.State.SetSenderChain` now documents that the state takes ownership of
  the ratchet key pair and chain key it is given and destroys the chain they
  supersede. Session establishment hands the state its own copy of the signed
  pre-key pair, which belongs to the pre-key store.
- **Breaking** — `record.NewKyberPreKey` takes a `*kem.GuardedKeyPair`, and
  `record.KyberPreKey.KeyPair()` is replaced by `PublicKey()` (public half),
  `GuardedKeyPair()` (an independent guarded copy) and `Destroy()`.
- **Breaking** — `record.State.SetPqRatchetState` returns an error, moves the
  caller's slice into guarded memory and destroys the state it replaces;
  `PqRatchetState()` returns a view into guarded memory that must not be
  retained.
- **Breaking** — `kem.NewGuardedSecretKeyFromSecret` returns an error and
  validates key type and length as `kem.NewSecretKey` does.
- **Breaking** — `svr.Backup4.Secret` is a `*secret.Secret32`; `NewBackup4`
  moves the caller's secret into guarded memory and `Destroy` releases it.
- CI's FIPS job runs `GODEBUG=fips140=only` instead of `fips140=on`, so a
  non-approved cryptographic operation now fails the gate instead of quietly
  succeeding. The new `make fips` target reproduces the job locally.
- Test fixtures in `pkg/svr`, `pkg/net`, `pkg/kdf` and `pkg/keys/chain` now use
  key material of the length production actually passes (32-byte SVR passwords,
  master secrets, IKMs and chain keys) rather than short strings.

### Added

- `record.State.DiscardClone`, which releases the guarded material of a working
  clone that is thrown away instead of committed. It is valid only on a state
  from `Clone` that was not passed to `CopyFrom`; live session states share
  their guarded objects and are not destroyable this way.
- `record.State.CommitClone`, which commits a working clone and releases what
  the commit superseded. `CopyFrom` keeps its existing pointer-copy semantics
  for callers that rely on them.
- `kem.GuardedFromPublicAndPrivate`, `kem.GuardedSecretKey.CloneSecret` and
  `secret.FromSecret`, for moving key material between the guarded key types
  and the persisted-state structures without transiting the Go heap.
- `docs/FIPS.md` — the repository's FIPS 140-3 posture and the exemption
  register for the tests that exercise primitives the Signal Protocol or an
  external conformance vector mandates and FIPS 140-3 does not approve. Those
  tests carry a `//go:build !fips140only` tag and run in every other job.
- `tests/fipsaudit` — a static audit of every non-test `.go` file in the module
  for non-approved primitives, against a file-and-symbol-scoped register. It
  catches a non-approved call in production code whether or not a gated test
  reaches it, and fails on stale register entries too. It is allowlist-based:
  inside the policed namespaces every package must be classified as approved or
  registered, so an unenumerated primitive fails closed. It covers the pure-Go
  primitives `GODEBUG=fips140=only` can never reject — Ristretto255,
  edwards25519, Argon2id, Round-3 Kyber — which do their own field arithmetic
  and never enter the Go Cryptographic Module, and it classifies every `go.mod`
  dependency so a new cryptographic one cannot arrive unpoliced.

## [0.1.0] - 2026-05-24

Initial release — complete pure-Go port of the Signal Protocol, byte-wire-compatible
with Rust libsignal pinned at `RUST_REV = 98915c442d814cd420f4e1a15630ade0d48e66ae` (v0.92.2).

### Added

#### Cryptographic primitives

- AES-256-CTR / AES-256-CBC / AES-256-GCM / AES-256-GCM-SIV (RFC 8452) (`pkg/cipher`)
- HKDF-SHA256 / HKDF-SHA512 with separate Extract/Expand API (`pkg/kdf`)
- Incremental HMAC-SHA256 / HMAC-SHA512 with chunked validation (`pkg/incrementalmac`)
- Curve25519 + XEdDSA + VXEdDSA signing (`pkg/ecc`)
- Elligator-2 + Ristretto255 helpers (`pkg/crypto/elligator`, `pkg/crypto/keyops`)
- ML-KEM-768 / ML-KEM-1024 (stdlib `crypto/mlkem`), Kyber-1024 (`cloudflare/circl`) (`pkg/kem`)
- Pure-Go libcrux incremental ML-KEM-768 (`pkg/mlkembraid/internal/incremental_mlkem768`)

#### Protocol layers

- ServiceId / ProtocolAddress / message types (SignalMessage, PreKeySignalMessage,
  SenderKeyMessage, SenderKeyDistributionMessage, DecryptionErrorMessage, PlaintextContent)
  (`pkg/protocol`)
- X3DH / PQXDH session establishment, Double Ratchet (`pkg/session`, `pkg/ratchet`)
- Sealed Sender v1 and v2 with multi-recipient + multi-root validation (`pkg/sealed`)
- SenderKey group messaging (`pkg/groups`)
- SPQR (Sparse Post-Quantum Ratchet) v1 default with FIFO eviction matching Rust upstream
  (`pkg/spqr`)
- ML-KEM Braid SCKA state machine (`pkg/mlkembraid`)
- Triple Ratchet (EC + PQ hybrid) (`pkg/tripleratchet`)
- Sesame multi-device session management (`pkg/sesame`)
- High-level facade with automatic address-binding for canonical ServiceId pairs
  (`pkg/sessionmanagement`)

#### Application layer

- Argon2id PIN hashing, account-entropy validation (`pkg/accountkeys`)
- Message backup: legacy + modern (`SBACKUP\x01`) frame formats; HMAC streaming
  validation; scramble walker (`pkg/backup`)
- SVR4 protocol incl. rotation arms + MasterKey/DeriveStorageKey helpers (`pkg/svr`)
- Key Transparency: VRF + Merkle proofs (`pkg/keytrans`)
- Media validation/sanitization: MP4/WebP via `pkg/media`; JPEG/PNG/GIF via
  `pkg/media/goextensions`
- Username generation, hashing, ZK proofs (`pkg/usernames`)

#### Attestation and networking

- SGX/DCAP attestation, Noise NK handshake, HSM enclave transport (`pkg/attest`)
- RSA key generation + X.509 self-signed certs with Rust-compatible RDN ordering
  (`pkg/devicetransfer`)
- Network DTOs (CDSI fixed-length serializers, ConnectionConfig, KeyTrans constants
  prod/staging), embedded Signal + Google trust roots (`pkg/net`, `pkg/net/embeddedcerts`)

#### Zero-knowledge

- POKSHO Stateful Hash Object (SHA-256 + HMAC-SHA-256 variants) (`pkg/poksho`)
- Generic anonymous credentials (Chase-Perrin-Zaverucha) with `RoomCredential` example
  (`pkg/zkcredential`)
- ZK groups: Auth / Profile-key / Receipt / Backup-auth / CallLink /
  GroupSendEndorsement credentials, presentation V1↔V3↔V4 back-compat, 25 exported
  wire-format constants matching Rust (`pkg/zkgroup`)

#### Testing and interop

- 52 Rust-emitted wire fixtures verified byte-for-byte against upstream commit `98915c44`
- Live cross-implementation runner: Rust↔Go round-trip tests for Session,
  SealedSenderV1, SealedSenderV2, SenderKey, Backup (both directions) via
  `make interop-live`
- Rust-test ports in `pkg/incrementalmac/rust_vectors_test.go`, sender-key state
  machine, `tests/interop/rust_integration_test.go`, full backup-frame unit suite,
  Rust XEdDSA KAT, RFC 7748/8032/4231/5869/8452 vectors
- Property-based session tests (rapid framework)
- Forensic audit clean (0 HIGH findings across 10 categories)

### Security

- Address-binding (proto field 6) enforced on decrypt for canonical ServiceId session
  pairs
- Constant-time MAC / signature / address-blob comparisons throughout
- All sensitive material wiped via `clear` + `secret.Secret.Destroy` on `defer`
- 0 gosec issues; 0 govulncheck vulnerabilities affecting our code; 0 staticcheck
  issues

### Notes

- `RUST_REV` pinned at `98915c442d814cd420f4e1a15630ade0d48e66ae` (v0.92.2)
- `pkg/mlkembraid` mirrors standalone `sparsepostquantumratchet` crate v1.5.1 (used
  as external dep by Rust libsignal)
- `pkg/spqr` mirrors the same SPQR upstream
- pre-1.0: breaking changes may land in any 0.x version; the recently-restored
  back-compat wrappers on `session.NewCipher`, `svr.MasterKey`, `pkg/tripleratchet`
  are intended to remain stable through 0.x
- Coverage: 90.7% total; per-package minimums declared for `pkg/groups/ratchet`,
  `pkg/mlkembraid`, `pkg/util/crypto/secret`, `pkg/tripleratchet` (defensive OOM
  panic blocks)
- SPQR `MinVersion` defaults to `V1` per Rust upstream policy
  (`rust/protocol/src/ratchet.rs:88,152` hard-codes `spqr::Version::V1`). Peers
  still running V0 must upgrade before initiating a session — this is intentional
  Rust-conformance, not a backwards-compat option.
- v0.1.0 is the initial tagged release. The SPQR receive path uses the SCKA
  encoding exclusively; any pre-tag experimental 12-byte `epoch||counter` payload
  is not accepted. There is no installed-base predating v0.1.0 to be
  backwards-compatible with.
- `staticcheck` checks `ST1003` (Go initialism — `ServiceId` → `ServiceID`) and
  `ST1016` (consistent receiver names) are deferred to v1.0 prep. They are
  documented exclusions in `staticcheck.conf` with an explanatory rationale and
  will be addressed alongside the v1.0 API freeze.

[Unreleased]: https://github.com/jeremyhahn/go-libsignal/compare/v0.3.0-alpha...HEAD
[0.3.0-alpha]: https://github.com/jeremyhahn/go-libsignal/compare/v0.2.0-alpha...v0.3.0-alpha
[0.2.0-alpha]: https://github.com/jeremyhahn/go-libsignal/compare/v0.1.2-alpha...v0.2.0-alpha
[0.1.0]: https://github.com/jeremyhahn/go-libsignal/releases/tag/v0.1.0
