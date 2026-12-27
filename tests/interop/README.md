# Interop tests

> **Status: REFERENCE**
> Layout, fixtures and commands of the tests under `tests/interop/`.

This directory holds the tests that compare the Go port with the Rust
libsignal reference implementation. There are two kinds:

- **Static fixture tests** read checked-in vectors. They need no Rust toolchain.
- **Live tests** run Rust binaries as subprocesses and exchange messages with
  Go. They need the `interop_live` build tag and the built binaries.

The upstream commit is recorded in `/RUST_REV` at the repository root.

## Layout

```
tests/interop/
├── *_test.go                 # static fixture tests
├── live_spqr_test.go         # live SPQR tests (tag interop_live)
├── live/                     # live session, sealed sender, SenderKey and
│                             # backup tests (tag interop_live)
├── fixtures/
│   ├── MANIFEST.toml         # fixture index: path, upstream, sha256, size
│   ├── accountkeys/          # PIN hash and backup key vectors
│   ├── attest/               # TCB info, SGX X.509 extension
│   ├── core/                 # service ID encoding
│   ├── crypto/               # AES-GCM, AES-CTR
│   ├── curve/                # scalar range
│   ├── kem/                  # Kyber-1024 and ML-KEM-1024 keys, read by
│   │                         # kem_interop_test.go
│   ├── keytrans/             # VRF proofs, commitments
│   ├── messagebackup/        # canonical backups, frame vectors, cases/
│   ├── net/                  # chat search response
│   ├── protocol/             # fingerprint, group ID
│   ├── svr/                  # SVR4 protocol
│   ├── usernames/            # username hash and proof
│   ├── wire/                 # vectors written by wire_emitter
│   └── zkgroup/              # presentations.go and known answers
├── loader/                   # Go package that reads the fixtures
├── rust/                     # Cargo project with three binaries
│   └── src/
│       ├── main.rs                # libsignal-interop: SPQR CLI
│       └── bin/
│           ├── interop_runner.rs  # peer for the tests in live/
│           └── wire_emitter.rs    # writes the emitted fixtures
├── scripts/
│   ├── check_fixtures.sh     # manifest and upstream check
│   └── refresh_fixtures.sh   # copies files from an upstream checkout
└── Dockerfile                # image for make interop-docker
```

## Make targets

| Target | What it does |
|--------|--------------|
| `make test-interop` | Runs the static tests in `./tests/interop/...` |
| `make interop-fixtures-check` | Checks the fixtures against `MANIFEST.toml` |
| `make interop-fixtures-refresh` | Copies upstream files over the fixtures; see the warning in [Refresh](#refresh) |
| `make interop-wire-emit` | Builds `wire_emitter` and rewrites the emitted fixtures |
| `make interop-live-build` | Builds the three Rust binaries |
| `make interop-live` | Builds the binaries, then runs every test in `live/` |
| `make interop-live-session` | Runs `TestLiveInterop_SessionRoundTrip*` |
| `make interop-live-sealed` | Runs `TestLiveInterop_SealedSender*` |
| `make interop-live-group` | Runs `TestLiveInterop_SenderKey*` |
| `make interop-live-backup` | Runs `TestLiveInterop_Backup*` |
| `make interop-docker` | Builds and runs the image; see [Docker](#docker) |

To run the static tests directly:

```
GOWORK=off go test -race -v ./tests/interop/...
```

## Fixtures

`MANIFEST.toml` lists 54 fixtures. To count them:

```
grep -c '^\[\[fixture\]\]' tests/interop/fixtures/MANIFEST.toml
```

The `upstream_kind` field says how a fixture relates to the Rust source. An
entry without the field is `verbatim`.

| Kind | Count | Meaning | Check against an upstream checkout |
|------|-------|---------|------------------------------------|
| `verbatim` | 10 | Copy of an upstream file | Bytes are identical |
| `extracted` | 24 | Constants taken from an upstream source file | Each `upstream_must_contain` string is in that file |
| `emitted` | 13 | Output of `wire_emitter` | None |
| `computed` | 5 | Derived from upstream data | None |
| `synthetic` | 2 | Written by hand | None |

### Drift check

`make interop-fixtures-check` compares the sha256 and size of every manifest
entry. CI runs it on pull requests to `main` and on pushes to `main`. When
`LIBSIGNAL_UPSTREAM` names a libsignal checkout, the script also does the
upstream check in the table above. The `conformance-fixtures` job in
`.github/workflows/interop.yml` does this at the pinned commit.

The check covers only files listed in the manifest. These fixtures are not
listed:

- `attest/sgx_x509_extension.der`
- the four files in `kem/`
- `keytrans/vrf_negative_proofs.json`
- `usernames/proof_known_answers.json`
- `wire/identity_key_pair.json`
- `wire/kem/kyber1024_kat.json`
- `zkgroup/profile_key_commitment_known_answers.json`

### Refresh

```
make interop-fixtures-refresh LIBSIGNAL_UPSTREAM=/path/to/libsignal
```

**Warning:** the script ignores `upstream_kind`. It is correct only for
`verbatim` entries. For an `extracted` entry it replaces the fixture with the
whole upstream source file. Restore every fixture that is not `verbatim` after
a run, or copy the `verbatim` files by hand.

After a refresh, update `sha256` and `size` in `MANIFEST.toml`.

### Add a fixture

1. Put the file in the matching subdirectory of `fixtures/`.
2. Add a `[[fixture]]` block with `path`, `upstream`, `sha256`, `size` and
   `purpose`. Set `upstream_kind` unless the file is a verbatim copy. An
   `extracted` entry also needs `upstream_must_contain`.
3. Write a test in `tests/interop/` that reads the file with `loader.Read` or
   `loader.MustRead` from
   `github.com/jeremyhahn/go-libsignal/tests/interop/loader`. Paths are
   relative to `fixtures/`, for example `loader.MustRead("crypto/aes_gcm_test.json")`.

Do not edit the bytes of a `verbatim` or `emitted` fixture by hand.

### KEM fixtures

`kem/` holds four files, copied from `rust/protocol/src/kem/test-data/`.

| File | Size (bytes) | Content |
|------|--------------|---------|
| `kyber1024_upstream_kat_public.dat` | 1568 | Kyber-1024 public key, no type prefix |
| `kyber1024_upstream_kat_decaps.dat` | 3168 | Kyber-1024 secret key, no type prefix |
| `mlkem1024_upstream_kat_public.dat` | 1569 | ML-KEM-1024 encapsulation key, `0x0A` type prefix |
| `mlkem1024_upstream_kat_decaps.dat` | 3169 | ML-KEM-1024 secret key in expanded form, `0x0A` type prefix |

Rust stores an ML-KEM-1024 secret key in the 3168-byte expanded form. Go's
`crypto/mlkem` accepts only the 64-byte seed (`d || z`), so Go cannot import
`mlkem1024_upstream_kat_decaps.dat`. The ML-KEM test parses the public key fixture, and checks
encapsulation and decapsulation with a key pair that Go generates.

### zkgroup presentations

`zkgroup/presentations.go` holds six byte slices taken from the `hex!` calls in
`rust/zkgroup/tests/integration_tests.rs`.

| Go variable | Content |
|---|---|
| `AuthCredentialPresentationV1Bytes` | V1 auth presentation; version `0x00` must be rejected |
| `AuthCredentialPresentationV4ResultBytes` | valid V4 auth presentation |
| `ProfileKeyCredentialPresentationV1Bytes` | valid V1 profile key presentation |
| `ProfileKeyCredentialPresentationV2ResultBytes` | valid V2 profile key presentation |
| `ProfileKeyCredentialPresentationV3ResultBytes` | valid V3 expiring presentation |
| `ProfileKeyCredentialPresentationV4ResultBytes` | valid V4 expiring presentation |

`TestInteropAdditionalKATsNotAvailable` in `zkgroup_presentations_test.go`
records which upstream flow tests have no static presentation bytes.

### Emitted fixtures

`make interop-wire-emit` writes 14 files under `fixtures/wire/` and one file,
`fixtures/messagebackup/frame_aes.json`. Run it after a change to `/RUST_REV`,
then update `MANIFEST.toml`. It needs the [Rust prerequisites](#prerequisites).

| File in `wire/` | Content |
|------|---------|
| `sealed_sender_v1.json` | Sealed Sender v1 ciphertext |
| `sealed_sender_v2_received.json` | Sealed Sender v2 received-format bytes for one recipient |
| `sealed_sender_v2_multi.json` | Sealed Sender v2 sent message, and the received bytes for each of 3 recipients |
| `senderkey_distribution.json` | `SenderKeyDistributionMessage` |
| `senderkey_message.json` | `SenderKeyMessage` |
| `fingerprint.json` | Displayable and scannable fingerprints, versions 1 and 2 |
| `signal_message.json` | `SignalMessage` with its MAC key |
| `prekey_signal_message.json` | `PreKeySignalMessage` version 3, no Kyber payload |
| `decryption_error_message.json` | `DecryptionErrorMessage` |
| `plaintext_content.json` | `PlaintextContent` |
| `identity_key_pair.json` | Serialized `IdentityKeyPair` |
| `spqr_pq_ratchet.json` | First SPQR message and the sender's message key |
| `group_send_endorsements.json` | `GroupSendEndorsementsResponse` |
| `kem/kyber1024_kat.json` | Kyber-1024 key pair, ciphertext and shared secret |

The emitter uses fixed seeds and pinned inputs, so that the same `/RUST_REV`
gives the same bytes. The tests that read these files do not need Rust.

## Live tests

### Prerequisites

- A Rust toolchain and `protoc`.
- A libsignal checkout at the `/RUST_REV` commit, in a directory named
  `libsignal` beside this repository. `rust/Cargo.toml` refers to its crates by
  relative path.

### Tests in live/

```
make interop-live
```

This builds the binaries and runs all 10 tests in `live/`. The `interop-live`
job in `.github/workflows/interop.yml` runs the same target.

| Tests | Checks |
|-------|--------|
| `TestLiveInterop_SessionRoundTrip_*` (2) | Session messages |
| `TestLiveInterop_SealedSender*` (4) | Sealed Sender v1 and v2 |
| `TestLiveInterop_SenderKey*` (2) | Group messages |
| `TestLiveInterop_Backup*` (2) | Backup frame encryption, with helpers in the test file and not `pkg/backup` |

Each area is tested in both directions: Rust encrypts and Go decrypts, then Go
encrypts and Rust decrypts.

The per-area targets do not build the binaries. Run `make interop-live-build`
first. A test is skipped, not failed, when its binary is absent.

### SPQR tests

No make target other than `interop-docker` selects the tests in
`live_spqr_test.go`; `make interop-live` runs only `live/`. Run them directly:

```
make interop-live-build
GOWORK=off go test -tags=interop_live -race -v -run TestInteropSPQR ./tests/interop/
```

Set `LIBSIGNAL_INTEROP_BIN` to use a `libsignal-interop` binary from another
path.

| Test | Checks |
|------|--------|
| `TestInteropSPQRRustSelfTest` | Rust to Rust: send and receive in both directions, keys agree |
| `TestInteropSPQRRustMultiRound` | Rust to Rust: 8 alternating rounds, all keys unique |
| `TestInteropSPQRRustToGoWireFormat` | Go parses a Rust message |
| `TestInteropSPQRWireFormatParityVerified` | `spqr.Recv` in Go accepts a Rust message |
| `TestInteropSPQRGoChainKDFSelfConsistency` | Go to Go round trip; needs no binary |
| `TestInteropSPQRRustToGoKeyParity` | Rust sends, Go receives, keys match |
| `TestInteropSPQRGoToRustKeyParity` | Go sends, Rust receives, keys match |

Both sides use the same wire format: version (`0x01`), varint epoch, varint
counter, message type, optional chunk. Epochs on the wire start at 1 and Go
chain epochs start at 0, so `chain_epoch = wire_epoch - 1`. `pkg/spqr` does
this conversion.

Limits:

- Rust and Go use different random number generators, so the same seed does not
  give the same `send` output. The tests check that the receiver accepts the
  bytes and derives the same key.
- The key parity tests cover the first epoch only. Later epochs depend on
  ML-KEM output that the two sides do not share here.

### Docker

`make interop-docker` builds `tests/interop/Dockerfile` and runs the image. The
build fails at the Rust stage, because the build context does not contain the
libsignal checkout that `rust/Cargo.toml` needs. Use the targets above with a
local toolchain.
