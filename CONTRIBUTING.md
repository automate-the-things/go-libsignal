# Contributing to go-libsignal

> **Status: NORMATIVE** · Scope: rules and setup for changes to go-libsignal
> Conflicts with this document are defects. Fix them here first.

Thank you for your interest in contributing. This document describes the
process, standards, and constraints that keep go-libsignal correct,
secure, and wire-compatible with the Rust libsignal upstream.

## Upstream-Pin Policy

This is the most important section of this document.

go-libsignal is a **byte-wire-compatible pure-Go port** of Rust
libsignal. Every public Go symbol must trace to a corresponding Rust
libsignal symbol at the commit pinned in `/RUST_REV` (repository root),
or to the documented standalone-crate equivalent:

| Package | Rust / standalone crate source |
|---|---|
| `pkg/spqr` | `sparsepostquantumratchet v1.5.1` |
| `pkg/mlkembraid` | `sparsepostquantumratchet v1.5.1` |
| All others | Rust libsignal at `RUST_REV` |

**Rules**

1. Document the Rust source path in the doc comment of every new public
   API symbol. Example: `// Mirrors Rust session_management::message_encrypt
   at rust/protocol/src/session_management.rs`.

2. Test vectors must match upstream byte-for-byte. The authoritative
   fixtures live under `tests/interop/fixtures/wire/*.json` and are
   emitted by the Rust binary at
   `tests/interop/rust/src/bin/wire_emitter.rs`.

3. **Bumping `RUST_REV`** follows
   [docs/maintainer/bumping-rust-rev.md](docs/maintainer/bumping-rust-rev.md)
   and requires:
   - Regenerating all wire fixtures via `make interop-wire-emit`
   - Updating the affected entries in `tests/interop/fixtures/MANIFEST.toml`
   - Re-running the full cross-implementation suite via
     `make interop-live`
   - All existing tests continuing to pass with zero byte-level
     divergence

4. Never introduce a symbol, algorithm, or wire-format extension that
   has no counterpart in the pinned Rust upstream without prior
   discussion and explicit approval in the PR.

## Development Setup

### Toolchain

- **Go 1.27.5 or later.** `go.mod` requires 1.27.5, and the CI workflows
  build with that version. When you change it, change `go.mod` and the
  workflows together.
- **Set `GOWORK=off`** when you run `go` directly. This repository has no
  `go.work` file, and the setting stops Go from using one in a parent
  directory. The Makefile and the CI workflows already set it.

  ```
  GOWORK=off go test ./...
  GOWORK=off go build ./...
  ```

### Fixture regeneration dependencies

The following are required only when building the Rust interop binaries
(`make interop-wire-emit`, `make interop-live`):

- Rust stable toolchain + `cargo` (version compatible with the pinned
  `RUST_REV`)
- `protoc` (Protocol Buffers compiler)
- A checkout of Rust libsignal at the commit in `RUST_REV`, in a directory
  named `libsignal` beside this repository. `tests/interop/rust/Cargo.toml`
  refers to it by relative path.

### Locked-memory requirement (`RLIMIT_MEMLOCK`)

`pkg/util/crypto/secret` uses `github.com/jeremyhahn/go-enclave`, which
locks every secret it holds in memory with `mlock(2)`. Each secret takes at
least one locked page, plus two guard pages that are not locked, and the test
suite holds thousands of secrets at once.
`TestGroupCipherDecryptTooFarInFuture` alone moves a sender chain more than
25,000 messages forward to exceed the `maxForwardJumps` limit.

**Run the suite with a locked-memory limit of at least 2 GiB.** `ulimit -l`
reports the limit in KiB, so 2 GiB is `2097152`. Below the limit the tests
fail with an allocation error that contains:

```
secret: allocation failed: enclave: could not allocate locked memory: mlock: cannot allocate memory
```

Many hosts and container runtimes default to 8 MiB, soft and hard, and a
process cannot raise its hard limit without `CAP_SYS_RESOURCE`:

- **Local shell**: raise the limit for the current shell, then run the tests
  from it:

  ```
  sudo prlimit --pid $$ --memlock=4294967296:4294967296
  ```

- **Container**: start it with `--ulimit memlock=4294967296:4294967296`.
- **CI**: the test jobs run on GitHub-hosted runners and raise the limit to
  4 GiB themselves.

Prefer a bounded figure such as 4 GiB to `unlimited` (`-1:-1`). Locked pages
cannot be swapped, so an unlimited run can pin all of the host's RAM.

If allocations still fail with enough locked memory, check
`vm.max_map_count`. Each secret uses several memory mappings, and the CI test
jobs raise this setting to 1048576:

```
sudo sysctl -w vm.max_map_count=1048576
```

## Commit Conventions

- **Subject**: short imperative sentence, ≤ 72 characters, no period.
  Example: `Add constant-time MAC comparison to pkg/cipher`
- **Body**: explain *why* the change is made, not just what. Reference
  the Rust symbol or issue being addressed.
- **DCO sign-off**: every commit must carry a `Signed-off-by` line.
  Use `git commit -s` to add it automatically.
- Every commit must leave the repository in a state where `make ci`
  passes in full. `make ci` needs `trivy` on `PATH`.

## Testing Requirements

The following gates must all pass before a PR is merged. `make ci` runs only
the first two, so run the others separately:

| Command | What it runs |
|---|---|
| `make ci` | Format check, vet, lint, security scans, `make test`, property tests, coverage, examples build |
| `make test` | All packages under the race detector, without the `slow` and `proptest` tests |
| `make integration-test` | The tests under `tests/`, verbose |
| `make interop-fixtures-check` | Every fixture against its SHA-256 in `MANIFEST.toml`; also against the upstream tree when `LIBSIGNAL_UPSTREAM` is set |
| `make fips` | Build + tests under `GODEBUG=fips140=only`, without the tests exempted in `docs/FIPS.md` |

`make fips` runs the suite against the Go Cryptographic Module with every
non-approved operation set to fail. `tests/fipsaudit` backs it with a static
scan of all production source, so a non-approved primitive is caught whether or
not a gated test reaches it. If either goes red, read `docs/FIPS.md` before
doing anything else: the answer is normally to fix the call site or the
fixture, and only a primitive an external protocol or conformance vector fixes
earns an entry in that document's exemption register. Reverting the flag,
skipping the job or narrowing its scope are not options.

**Coverage targets**

`make coverage` fails when total coverage is below 90%. To check one package,
run `make coverage-<package path>`, for example `make coverage-pkg/cipher`.
The per-package minimums are:

| Package | Minimum coverage |
|---|---|
| `pkg/groups/ratchet` | 87% |
| `pkg/mlkembraid` | 87% |
| `pkg/tripleratchet` | 87% |
| `pkg/util/crypto/secret` | 95% |
| All others | 90% |

The Makefile sets these minimums and gives the reason for each one that is
below 90%.

**Error handling**: all error conditions must use typed error values
declared in the package's `errors.go`. Never use `fmt.Errorf` to
construct a new error type, and never suppress errors with `_`.

## Security-Sensitive Pull Requests

Any PR that touches the following packages must be flagged for explicit
security review by including the label `security-review` and a
**forensic-audit-style description** in the PR body:

```
pkg/cipher    pkg/kdf       pkg/kem        pkg/ecc
pkg/mlkembraid pkg/spqr     pkg/session    pkg/ratchet
pkg/sealed    pkg/backup    pkg/svr        pkg/zkgroup
pkg/zkcredential pkg/poksho pkg/protocol
```

The forensic-audit description must cover:

- Which Rust symbol(s) the change corresponds to
- Why the current behavior is incorrect or incomplete
- What invariants the new code preserves (and how you verified them)
- Whether test vectors were regenerated or extended
- Any constant-time properties asserted or relied upon

Security-sensitive PRs will not be merged without at least one explicit
approving review from a maintainer who has read the audit notes.

## Branching Model

- `main` is the release branch. It must always be releasable.
- All work happens on short-lived feature branches named
  `<scope>/<short-description>`, e.g., `kem/mlkem768-keygen-fix`.
- Merge via PR only; direct pushes to `main` are not permitted.
- Rebase onto `main` before requesting review; merge commits are not
  accepted.

## Developer Certificate of Origin (DCO)

By contributing to this project you certify, under the terms of the
[Developer Certificate of Origin v1.1](https://developercertificate.org/),
that you have the right to submit the contribution. Add a sign-off to
every commit:

```
git commit -s -m "Your commit message"
```

This produces:

```
Signed-off-by: Your Name <you@example.com>
```

PRs that contain unsigned commits will not be merged.
