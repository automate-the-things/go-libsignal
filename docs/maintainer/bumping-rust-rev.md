# Bumping the Pinned Rust libsignal Commit

> **Status: REFERENCE** · Last verified: 2026-12-23
> Maintainer runbook for go-libsignal, owned by this repository.

`/RUST_REV` pins the upstream Rust libsignal commit that every byte-level test in this repository
depends on. A bump is security-sensitive. Follow the steps in order; each gate protects the one
after it.

The first line of `RUST_REV` is the commit SHA, the second is the tag, and a comment follows. The
upstream is `github.com/signalapp/libsignal`.

---

## Prerequisites

- **A feature branch with a clean working tree.** Changes reach `main` by pull request only.
- **An upstream checkout at `../libsignal`,** beside this repository. `tests/interop/rust/Cargo.toml`
  has path dependencies on that directory, so the Rust binaries build only from there.
  `LIBSIGNAL_UPSTREAM` tells the fixture scripts where upstream is; it does not change what cargo
  builds.
- **Tools on `PATH`:** `go`, `cargo`, `rustc`, `protoc` (the Rust build needs it), `python3` and
  `sha256sum`. `protoc-gen-go` is needed only if a `.proto` file changes.
- **A locked-memory limit (`ulimit -l`) of at least 2 GiB** for the Go tests. See
  [CONTRIBUTING.md](../../CONTRIBUTING.md#locked-memory-requirement-rlimit_memlock).
- **`GOWORK=off`** for any `go` command you run directly, because a parent `go.work` can select
  other modules or another toolchain. The Makefile sets it for its own targets.
- **The target commit:** its full 40-character SHA and its tag, or `unreleased` if it has none.

Run every command from the repository root.

---

## Step 1: Check the New Commit Against the Current Fixtures

```sh
git -C ../libsignal fetch --tags origin
git -C ../libsignal checkout <new-sha>
git -C ../libsignal rev-parse HEAD

LIBSIGNAL_UPSTREAM=../libsignal tests/interop/scripts/check_fixtures.sh
```

Confirm that `rev-parse` prints the new SHA. The script compares against whatever is checked out,
and the revision in its messages is read from `RUST_REV`, so it still names the old pin here.

The script exits 3 and lists each fixture that drifted from upstream, or exits 0 with an `OK` line.
Exit 1 or 2 means that the committed fixtures do not match the manifest; fix that first.

**Record the drift list.** It is the start of the review in Step 5, not all of it. What the script
compares depends on the fixture's `upstream_kind` in `tests/interop/fixtures/MANIFEST.toml`:

| `upstream_kind` | Comparison with upstream |
|---|---|
| none (verbatim copy) | Byte for byte |
| `extracted` | Each `upstream_must_contain` string must still occur in the upstream source file |
| `emitted`, `computed`, `synthetic` | None |

An `OK` here therefore does not show that the new commit is wire-identical. Complete every step
even when the list is empty.

---

## Step 2: Regenerate the Fixtures

### Align the Rust harness

1. In `tests/interop/rust/Cargo.toml`, compare the `spqr` tag and the `curve25519-dalek` patch with
   the versions that the new upstream commit uses. Update them if they differ.
2. In `tests/interop/rust/src/bin/wire_emitter.rs`, update the `RUST_REV` constant and the version
   and line numbers in the `source` strings. The emitter writes them into every fixture, and does
   not read `/RUST_REV`.
3. Update the upstream pin comments in `wire_emitter.rs` and `interop_runner.rs` in the same
   directory.

### Emitted fixtures

```sh
make interop-wire-emit
git diff -- tests/interop/fixtures
```

The target builds `wire_emitter` against `../libsignal`, then writes
`tests/interop/fixtures/wire/` and `tests/interop/fixtures/messagebackup/frame_aes.json`. Its random
inputs are seeded, so the output is reproducible. Commit `tests/interop/rust/Cargo.lock` if the
build changes it.

Read the diff. A change outside the `rust_rev`, `source` and `purpose` fields is a change in
upstream output: add that fixture to the drift list.

### Verbatim fixtures

For each drifted verbatim fixture, copy the file by its manifest `path` and `upstream` values:

```sh
cp ../libsignal/rust/<upstream> tests/interop/fixtures/<path>
```

If a file under `protocol/kem/` changes, copy it to `tests/interop/fixtures/kem/` as well. That
directory holds a second copy which the manifest does not list.

Do not use `make interop-fixtures-refresh`. It ignores `upstream_kind`, so it overwrites extracted
and computed fixtures with the upstream files they were derived from.

### Extracted, computed and synthetic fixtures

No script regenerates these. For each extracted or computed fixture, read the upstream file named in
the manifest and compare it with the old pin. Update the fixture by hand if its values changed, and
update `upstream_must_contain` if the upstream text moved or was reworded. This includes the
presentation bytes in `zkgroup/presentations.go`, which are extracted from
`zkgroup/tests/integration_tests.rs`: compare each byte string there with the upstream test.

A synthetic fixture has an empty `upstream`, so there is no file to compare. Check that it still
does what its `purpose` says and that the Go code still returns the error named there.

### Manifest

For every fixture whose bytes changed, update its entry in `MANIFEST.toml`:

- `sha256`: from `sha256sum tests/interop/fixtures/<path>`.
- `size`: the new byte count, from `wc -c`.
- `purpose`: only if what the fixture proves has changed.

`wire/identity_key_pair.json` and `wire/kem/kyber1024_kat.json` are emitted but have no manifest
entry, so only the diff above and the Go tests cover them.

These fixtures have no manifest entry either, and the emitter does not write them. The check script
never reads them, so review each one by hand against upstream:

- `attest/sgx_x509_extension.der`
- `keytrans/vrf_negative_proofs.json`
- `usernames/proof_known_answers.json`
- `zkgroup/profile_key_commitment_known_answers.json`

Run the check again:

```sh
LIBSIGNAL_UPSTREAM=../libsignal tests/interop/scripts/check_fixtures.sh
```

It must exit 0 and print `OK <n> fixture(s) match manifest AND upstream rev <sha>`.

---

## Step 3: Update RUST_REV

Replace the first two lines and keep the comment block:

```
<new-sha>
<new-tag>
# Upstream Rust libsignal (github.com/signalapp/libsignal) pin.
# This commit is the source of truth for every byte-wire format,
# constant, DST, KDF info string, and serialization layout in this repo.
# Bump only after regenerating tests/interop/ vectors and confirming
# the full Go test suite passes against the new fixtures.
```

The SHA must be the first line that is neither blank nor a comment: the scripts and workflows read
that line.

---

## Step 4: Run the Gates

```sh
# Format, vet, lint, security scans, tests with the race detector,
# property tests, total coverage, and the examples build
make ci

# Build and tests in FIPS 140-3 mode
make fips

# Fixtures against the manifest; needs no upstream checkout
make interop-fixtures-check

# Build the Rust binaries and run the live Rust and Go tests
make interop-live
```

`make ci` runs none of the other three. Its coverage gate requires 90% in total and does not check
packages one by one. For each package you change, also run its own gate, for example
`make coverage-pkg/kdf`. That gate requires 90% too, unless the Makefile sets a different minimum for
the package (`COVERAGE_MIN_<package>`).

A failure can be the port work that this bump needs. Use Step 5 to find the cause, fix it, and run
the gates again. Do not skip a gate.

---

## Step 5: Triage Wire-Format Changes

For every fixture on the drift list, read the upstream diff and find out why it changed:

```sh
git -C ../libsignal diff <old-sha> <new-sha> -- rust/<path>
```

| Cause | What to check in the Go port |
|---|---|
| Constant renamed or changed (KDF info string, DST, version byte) | Search `pkg/` for the old literal and update it |
| Field added to a proto | Update the matching `.proto` file in `pkg/proto/` or `pkg/svr/svrpb/`, then regenerate its Go code |
| Wire layout changed | Compare the serialization order in `pkg/serialize/` and the package that owns the message |
| Crypto primitive parameter changed | Review `pkg/cipher`, `pkg/kdf`, `pkg/ecc` or `pkg/kem` |

No make target generates the protobuf code. For `wire.proto`, for example:

```sh
protoc -I pkg/proto --go_out=. \
  --go_opt=module=github.com/jeremyhahn/go-libsignal wire.proto
```

Not every behavior has a fixture. Read the rest of the upstream diff for the crates this library
ports as well.

Confirm that the Go code matches the new Rust behavior in each case, and fix it where it does not.

---

## Step 6: Audit the Changed Packages

For every package whose Go code changed in Step 5, verify:

- **KDF input order:** key material, salt and info are combined in the same order as in Rust.
- **Byte order:** no integer or concatenated field is reversed relative to upstream.
- **Domain separation:** every DST and KDF info string matches the Rust constant byte for byte,
  including any length prefix.
- **MAC and AEAD inputs:** the authenticated data has the same scope and order.
- **Constant-time comparison:** secret-dependent comparisons use `subtle.ConstantTimeCompare` or
  `hmac.Equal`, with no early exit added.

Name the Rust source path in the doc comment of the code you change. In the pull request,
follow the
[security-sensitive pull request](../../CONTRIBUTING.md#security-sensitive-pull-requests) rules.

---

## Step 7: Confirm Live Interop

If Step 5 or 6 changed any code, run all of Step 4 again. Then check the output of:

```sh
make interop-live
```

All 10 tests in `tests/interop/live/` must pass, with none skipped.

This target does not run the live SPQR tests in `tests/interop/live_spqr_test.go`. If the `spqr` tag,
`pkg/spqr`, `pkg/mlkembraid` or `pkg/tripleratchet` changed, run them after the build above:

```sh
LIBSIGNAL_INTEROP_BIN="$PWD/tests/interop/rust/target/release/libsignal-interop" \
  GOWORK=off go test -tags=interop_live -race -v -run TestInteropSPQR ./tests/interop/
```

Use an absolute path, and check the skipped tests: a missing binary skips all of them.
`TestInteropSPQRRustToGoKeyParity` and `TestInteropSPQRGoToRustKeyParity` also skip when the
version negotiation has not produced a key yet; no other test may be skipped.

---

## Step 8: Update the Documentation

Find what still names the old pin:

```sh
git grep -n -e '<first 7 characters of old-sha>' -e '<old-tag>'
```

- `README.md`: the Rust badge and its commit link, the introduction, and the pinned upstream row.
- `SECURITY.md`: the version and commit in the Reference section.
- Go comments that cite the old commit: update each one after checking its claim against the new
  commit.
- Released `CHANGELOG.md` sections and release notes: leave them as they are.

Add an entry to `CHANGELOG.md` under `## [Unreleased]`:

```markdown
### Changed

- **RUST_REV bump**: `<old-sha>` (<old-tag>) -> `<new-sha>` (<new-tag>).
  - Fixtures regenerated: <paths>
  - Go-side changes: <one line per package: what changed and why>
  - New typed errors: <list or "none">
  - New public symbols: <list or "none">
  - Removed or renamed public symbols: <list or "none">
```

Open a pull request to `main`. A change to `RUST_REV` or `tests/interop/` starts
`.github/workflows/interop.yml`, which clones upstream at the pinned commit, compares the fixtures
and runs `make interop-live`. Both its `Interop Gate` and the `CI Gate` from
`.github/workflows/ci.yml` must pass before you merge.

---

## Step 9: Release

Skip this step if the bump does not need its own module version.

The Makefile has a target for alpha releases only. Do not create or push the tag by hand.

1. In a pull request, rename `## [Unreleased]` in `CHANGELOG.md` to `## [X.Y.Z-alpha] - YYYY-MM-DD`
   and add a new empty `## [Unreleased]` above it. The target requires that version heading.
2. In the same pull request, set `VERSION` to `X.Y.Z-alpha`, without a `v`, and add
   `RELEASE_NOTES_vX.Y.Z-alpha.md` at the repository root. Without that file the release workflow
   publishes `RELEASE_NOTES_v0.1.0.md` as the release body.
3. After the merge, from a clean and current `main` whose CI passed:

   ```sh
   make release-alpha VERSION=vX.Y.Z-alpha
   ```

The target refuses a version that is not above every existing release tag. It creates an annotated
tag and pushes `main` and that tag together. If `VERSION` does not yet hold the version, it writes
and commits it first. It needs:

- `AGENT_GIT`: an executable wrapper that runs git with the release signing identity
  (default `agent-git.sh`, found on `PATH`).
- `RELEASE_REMOTE`: the git remote to push to (default `dev`). The target refuses a GitHub remote,
  so publishing to GitHub is a separate step that it does not perform.

On the host that receives the tag, `.github/workflows/release.yml` checks that the tag matches
`VERSION`, builds and vets the module, generates an SBOM, and creates the release.

---

## Rollback

To drop an uncommitted bump and return to the previous pin:

```sh
git restore --source=HEAD --staged --worktree -- RUST_REV tests/interop/fixtures tests/interop/rust
git status --short
git -C ../libsignal checkout <old-sha>
LIBSIGNAL_UPSTREAM=../libsignal tests/interop/scripts/check_fixtures.sh
```

The check must exit 0. It reads only the files that the manifest lists, so remove any new untracked
fixture that `git status` shows. Restore any changes you made in `pkg/` and the documentation too.

---

## Cadence

- **Quarterly** is reasonable for routine bumps.
- **Immediately** for an upstream fix to a vulnerability in code that this library ports. Follow the
  disclosure rules in [SECURITY.md](../../SECURITY.md) before you publish details.
- A security bump follows the same steps. Do not shorten Steps 5 and 6 under time pressure.
