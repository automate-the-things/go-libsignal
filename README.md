# go-libsignal

> **Status: REFERENCE**
> Introduction to the go-libsignal module: installation, a first session, features and build targets.

[![Go Reference](https://pkg.go.dev/badge/github.com/jeremyhahn/go-libsignal.svg)](https://pkg.go.dev/github.com/jeremyhahn/go-libsignal)
[![Go Version](https://img.shields.io/badge/go-1.27.5-blue.svg)](https://go.dev/dl/)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](https://www.gnu.org/licenses/gpl-3.0.html)
[![CI](https://github.com/jeremyhahn/go-libsignal/actions/workflows/ci.yml/badge.svg)](https://github.com/jeremyhahn/go-libsignal/actions/workflows/ci.yml)
[![Rust Rev](https://img.shields.io/badge/rust--libsignal-v0.92.2%4098915c44-orange.svg)](https://github.com/signalapp/libsignal/commit/98915c44)

A pure-Go implementation of the Signal Protocol, wire-compatible with Rust libsignal v0.92.2 at commit `98915c44`. Supports PQXDH session establishment, Double Ratchet, SenderKey groups, Sealed Sender v1/v2, post-quantum SPQR + ML-KEM Braid + Triple Ratchet, message backups, secure value recovery, zero-knowledge credentials, and key transparency.

## Status

| Dimension | Detail |
|---|---|
| Unit tests | `make test` (race detector on) |
| Coverage | `make coverage`; fails below 90% total, with per-package minimums set in the `Makefile` |
| Static analysis | `make lint` and `make security` (gosec, govulncheck, staticcheck, `go mod verify`, trivy) |
| Cross-implementation interop | 10 live Rust↔Go tests in `tests/interop/live`; run with `make interop-live` |
| Pinned upstream | Rust libsignal v0.92.2 (commit `98915c44`) |
| API stability | 0.x — breaking changes possible; see CHANGELOG |

## Installation

```bash
go get github.com/jeremyhahn/go-libsignal@v0.3.2-alpha
```

The Go version that you need is set by the `go` directive in `go.mod`:

- **The release `v0.3.2-alpha`**, which the command above installs, needs Go 1.27.4 or later.
- **A checkout of this repository** needs Go 1.27.5 or later.

## Quickstart

The following example establishes a PQXDH session between Alice and Bob and
exchanges a single encrypted message. `examples/simple-session` is a similar
program you can run from a checkout.

```go
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"

	"github.com/jeremyhahn/go-libsignal/pkg/ecc"
	"github.com/jeremyhahn/go-libsignal/pkg/keys/identity"
	"github.com/jeremyhahn/go-libsignal/pkg/keys/prekey"
	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
	"github.com/jeremyhahn/go-libsignal/pkg/serialize"
	"github.com/jeremyhahn/go-libsignal/pkg/session"
	"github.com/jeremyhahn/go-libsignal/pkg/state/record"
	"github.com/jeremyhahn/go-libsignal/pkg/state/store"
	"github.com/jeremyhahn/go-libsignal/pkg/util/keyhelper"
	"github.com/jeremyhahn/go-libsignal/pkg/util/optional"
)

// jsonKyberSerializer is a minimal JSON serializer for KyberPreKey records.
// The serialize.Serializer struct does not include a KyberPreKey field, so
// callers provide their own implementation of record.KyberPreKeySerializer.
// The output contains the private key: encrypt it before writing it to storage.
type jsonKyberSerializer struct{}

func (j *jsonKyberSerializer) Serialize(s *record.KyberPreKeyStructure) ([]byte, error) {
	return json.Marshal(s)
}

func (j *jsonKyberSerializer) Deserialize(b []byte) (*record.KyberPreKeyStructure, error) {
	var s record.KyberPreKeyStructure
	return &s, json.Unmarshal(b, &s)
}

func main() {
	sr := serialize.NewProtobufSerializer()

	// --- Bob publishes a prekey bundle (normally fetched from a key server) ---

	bobIdentity, err := keyhelper.GenerateIdentityKeyPair()
	must(err)
	bobRegID := keyhelper.GenerateRegistrationID()
	bobPreKeys, err := keyhelper.GeneratePreKeys(0, 1, sr.PreKeyRecord)
	must(err)
	bobSignedPreKey, err := keyhelper.GenerateSignedPreKey(bobIdentity, 0, sr.SignedPreKeyRecord)
	must(err)
	bobKyberPreKey, err := keyhelper.GenerateKyberPreKey(bobIdentity.PrivateKey(), 42, &jsonKyberSerializer{})
	must(err)

	// Address names are ServiceId strings. Any other name (a phone number, "bob")
	// leaves messages without address binding.
	bobAddress := protocol.NewSignalAddress("00000000-0000-4000-8000-00000000000b", 1)
	bobBundle := prekey.NewBundleWithKyber(
		bobRegID,
		bobAddress.DeviceID(),
		bobPreKeys[0].ID(),
		bobSignedPreKey.ID(),
		bobPreKeys[0].KeyPair().PublicKey(),
		bobSignedPreKey.KeyPair().PublicKey(),
		bobSignedPreKey.Signature(),
		bobIdentity.PublicKey(),
		&optional.Uint32{Value: 42},
		bobKyberPreKey.PublicKey(),
		bobKyberPreKey.Signature(),
	)

	// --- Alice builds a session from Bob's bundle ---

	aliceIdentity, err := keyhelper.GenerateIdentityKeyPair()
	must(err)
	aliceAddress := protocol.NewSignalAddress("00000000-0000-4000-8000-00000000000a", 1)

	aliceSessionStore := newInMemSessionStore(sr)
	alicePreKeyStore := newInMemPreKeyStore()
	aliceSignedPreKeyStore := newInMemSignedPreKeyStore()
	aliceIdentityStore := newInMemIdentityKeyStore(aliceIdentity, keyhelper.GenerateRegistrationID())

	aliceBuilder := session.NewBuilderWithKyber(
		aliceSessionStore,
		alicePreKeyStore,
		aliceSignedPreKeyStore,
		aliceIdentityStore,
		newInMemKyberPreKeyStore(),
		bobAddress,
		sr,
	)
	must(aliceBuilder.ProcessBundle(bobBundle))

	// --- Alice encrypts ---

	aliceCipher := session.NewCipherWithLocalAddress(aliceBuilder, aliceAddress, bobAddress)
	ciphertext, err := aliceCipher.Encrypt([]byte("Hello, Bob!"))
	must(err)

	wire, err := ciphertext.Serialize()
	must(err)

	// --- Bob decrypts ---

	bobSessionStore := newInMemSessionStore(sr)
	bobPreKeyStoreFull := newInMemPreKeyStore()
	for _, pk := range bobPreKeys {
		must(bobPreKeyStoreFull.StorePreKey(pk.ID().Value,
			record.NewPreKey(pk.ID().Value, pk.KeyPair(), sr.PreKeyRecord)))
	}
	bobSignedPreKeyStore := newInMemSignedPreKeyStore()
	must(bobSignedPreKeyStore.StoreSignedPreKey(bobSignedPreKey.ID(),
		record.NewSignedPreKey(bobSignedPreKey.ID(), bobSignedPreKey.Timestamp(),
			bobSignedPreKey.KeyPair(), bobSignedPreKey.Signature(), sr.SignedPreKeyRecord)))
	bobKyberStore := newInMemKyberPreKeyStore()
	must(bobKyberStore.StoreKyberPreKey(42, bobKyberPreKey))
	bobIdentityStore := newInMemIdentityKeyStore(bobIdentity, bobRegID)

	bobBuilder := session.NewBuilderWithKyber(
		bobSessionStore,
		bobPreKeyStoreFull,
		bobSignedPreKeyStore,
		bobIdentityStore,
		bobKyberStore,
		aliceAddress,
		sr,
	)

	received, err := protocol.NewPreKeySignalMessageFromBytes(wire, sr.PreKeySignalMessage, sr.SignalMessage)
	must(err)

	// The cipher accepts a message without addresses after the MAC check alone,
	// so a receiver that requires address binding checks for them first.
	if len(received.WhisperMessage().Addresses()) == 0 {
		log.Fatal("message carries no addresses")
	}

	// DecryptPreKeyMessage stores the session and consumes the pre-keys only
	// after the message decrypts.
	bobCipher := session.NewCipherWithLocalAddress(bobBuilder, bobAddress, aliceAddress)
	plaintext, deferred, err := bobCipher.DecryptPreKeyMessage(bobBuilder, received)
	// The store keeps its own copy of the new session: release the caller's.
	// The actions also come back when a step after StoreSession failed.
	if deferred != nil {
		deferred.SessionRecord.Destroy()
	}
	must(err)

	if !bytes.Equal(plaintext, []byte("Hello, Bob!")) {
		log.Fatalf("unexpected plaintext: %q", plaintext)
	}
	fmt.Println("Decrypted:", string(plaintext))
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// Minimal in-memory store implementations (implement the store interfaces).
// In production, back these with a persistent database.
// ---------------------------------------------------------------------------

type inMemSessionStore struct {
	sessions   map[string]*record.Session // the store's own copies
	lent       map[string]*record.Session // the copy the last LoadSession handed out
	serializer *serialize.Serializer
}

func newInMemSessionStore(sr *serialize.Serializer) *inMemSessionStore {
	return &inMemSessionStore{
		sessions:   make(map[string]*record.Session),
		lent:       make(map[string]*record.Session),
		serializer: sr,
	}
}

// LoadSession returns a copy: the cipher changes the loaded record before it
// stores it, also in a call that then fails. The call that loaded the
// previous copy for this address has returned, so the store releases it now.
func (s *inMemSessionStore) LoadSession(addr *protocol.SignalAddress) (*record.Session, error) {
	key := addr.String()
	s.lent[key].Destroy()
	delete(s.lent, key)
	var r *record.Session
	if stored, ok := s.sessions[key]; ok {
		c, err := stored.Copy()
		if err != nil {
			return nil, err
		}
		r = c
	} else {
		r = record.NewSession(s.serializer.Session, s.serializer.State)
	}
	s.lent[key] = r
	return r, nil
}

func (s *inMemSessionStore) GetSubDeviceSessions(_ string) ([]uint32, error) { return nil, nil }

// StoreSession keeps its own copy, so the caller's record stays separate, and
// releases the entry it replaces. The caller may still use its record.
func (s *inMemSessionStore) StoreSession(addr *protocol.SignalAddress, r *record.Session) error {
	c, err := r.Copy()
	if err != nil {
		return err
	}
	s.sessions[addr.String()].Destroy()
	s.sessions[addr.String()] = c
	return nil
}

func (s *inMemSessionStore) ContainsSession(addr *protocol.SignalAddress) (bool, error) {
	_, ok := s.sessions[addr.String()]
	return ok, nil
}

func (s *inMemSessionStore) DeleteSession(addr *protocol.SignalAddress) error {
	s.sessions[addr.String()].Destroy()
	delete(s.sessions, addr.String())
	return nil
}

func (s *inMemSessionStore) DeleteAllSessions() error {
	for _, r := range s.sessions {
		r.Destroy()
	}
	s.sessions = make(map[string]*record.Session)
	return nil
}

var _ store.Session = (*inMemSessionStore)(nil)

type inMemPreKeyStore struct{ m map[uint32]*record.PreKey }

func newInMemPreKeyStore() *inMemPreKeyStore {
	return &inMemPreKeyStore{m: make(map[uint32]*record.PreKey)}
}

func (p *inMemPreKeyStore) LoadPreKey(id uint32) (*record.PreKey, error) { return p.m[id], nil }
func (p *inMemPreKeyStore) StorePreKey(id uint32, r *record.PreKey) error {
	p.m[id] = r
	return nil
}
func (p *inMemPreKeyStore) ContainsPreKey(id uint32) (bool, error) { _, ok := p.m[id]; return ok, nil }

// RemovePreKey deletes the key and releases its locked private key.
func (p *inMemPreKeyStore) RemovePreKey(id uint32) error {
	r := p.m[id]
	delete(p.m, id)
	if r != nil {
		r.KeyPair().ZeroizePrivateKey()
	}
	return nil
}

var _ store.PreKey = (*inMemPreKeyStore)(nil)

type inMemSignedPreKeyStore struct{ m map[uint32]*record.SignedPreKey }

func newInMemSignedPreKeyStore() *inMemSignedPreKeyStore {
	return &inMemSignedPreKeyStore{m: make(map[uint32]*record.SignedPreKey)}
}

func (s *inMemSignedPreKeyStore) LoadSignedPreKey(id uint32) (*record.SignedPreKey, error) {
	return s.m[id], nil
}
func (s *inMemSignedPreKeyStore) LoadSignedPreKeys() ([]*record.SignedPreKey, error) {
	var out []*record.SignedPreKey
	for _, v := range s.m {
		out = append(out, v)
	}
	return out, nil
}
func (s *inMemSignedPreKeyStore) StoreSignedPreKey(id uint32, r *record.SignedPreKey) error {
	s.m[id] = r
	return nil
}
func (s *inMemSignedPreKeyStore) ContainsSignedPreKey(id uint32) (bool, error) {
	_, ok := s.m[id]
	return ok, nil
}
func (s *inMemSignedPreKeyStore) RemoveSignedPreKey(id uint32) error {
	delete(s.m, id)
	return nil
}

var _ store.SignedPreKey = (*inMemSignedPreKeyStore)(nil)

type inMemIdentityKeyStore struct {
	trusted    map[string]*identity.Key
	keypair    *identity.KeyPair
	localRegID uint32
}

func newInMemIdentityKeyStore(kp *identity.KeyPair, regID uint32) *inMemIdentityKeyStore {
	return &inMemIdentityKeyStore{trusted: make(map[string]*identity.Key), keypair: kp, localRegID: regID}
}

func (i *inMemIdentityKeyStore) GetIdentityKeyPair() *identity.KeyPair { return i.keypair }
func (i *inMemIdentityKeyStore) GetLocalRegistrationId() uint32         { return i.localRegID }
func (i *inMemIdentityKeyStore) SaveIdentity(addr *protocol.SignalAddress, key *identity.Key) (store.IdentityChange, error) {
	prev, had := i.trusted[addr.String()]
	i.trusted[addr.String()] = key
	if had && prev.Fingerprint() != key.Fingerprint() {
		return store.IdentityChangeReplacedExisting, nil
	}
	return store.IdentityChangeNewOrUnchanged, nil
}
func (i *inMemIdentityKeyStore) IsTrustedIdentity(addr *protocol.SignalAddress, key *identity.Key, _ store.Direction) (bool, error) {
	t := i.trusted[addr.String()]
	return t == nil || t.Fingerprint() == key.Fingerprint(), nil
}
func (i *inMemIdentityKeyStore) GetIdentity(addr *protocol.SignalAddress) (*identity.Key, error) {
	return i.trusted[addr.String()], nil
}

var _ store.IdentityKey = (*inMemIdentityKeyStore)(nil)

type inMemKyberPreKeyStore struct{ m map[uint32]*record.KyberPreKey }

func newInMemKyberPreKeyStore() *inMemKyberPreKeyStore {
	return &inMemKyberPreKeyStore{m: make(map[uint32]*record.KyberPreKey)}
}

// LoadKyberPreKey reports a missing key with store.ErrStoreNotFound.
func (k *inMemKyberPreKeyStore) LoadKyberPreKey(id uint32) (*record.KyberPreKey, error) {
	r, ok := k.m[id]
	if !ok {
		return nil, &store.ErrStoreNotFound{Op: "LoadKyberPreKey", ID: id}
	}
	return r, nil
}
func (k *inMemKyberPreKeyStore) StoreKyberPreKey(id uint32, r *record.KyberPreKey) error {
	k.m[id] = r
	return nil
}

// MarkKyberPreKeyUsed treats every key as one-time: it deletes the record and
// releases its locked private key.
func (k *inMemKyberPreKeyStore) MarkKyberPreKeyUsed(id uint32, _ uint32, _ ecc.ECPublicKeyable) error {
	r := k.m[id]
	delete(k.m, id)
	if r != nil {
		r.Destroy()
	}
	return nil
}
func (k *inMemKyberPreKeyStore) ContainsKyberPreKey(id uint32) (bool, error) {
	_, ok := k.m[id]
	return ok, nil
}
```

> **Note on the store interfaces.** The in-memory implementations above satisfy `store.Session`, `store.PreKey`, `store.SignedPreKey`, `store.IdentityKey`, and `store.KyberPreKey`. In production, replace them with implementations backed by SQLite, a key-value store, or any persistent layer your application uses. `store.KyberPreKey.MarkKyberPreKeyUsed` must delete a one-time pre-key. A store that holds the record in memory must also call its `Destroy()`, which releases the locked private key. For a last-resort pre-key it must keep the record, remember each (Kyber pre-key ID, signed pre-key ID, base key) triple, and return an error such as `store.ErrLastResortReplay` when a triple repeats.

## Feature Matrix

| Component | Package | Status |
|---|---|---|
| **Cryptographic primitives** | | |
| AES-256-GCM-SIV (RFC 8452) | `pkg/cipher` | Implemented |
| HPKE (hybrid public-key encryption) | `pkg/cipher` | Implemented |
| HKDF (RFC 5869) | `pkg/kdf` | Implemented |
| XEdDSA / VXEdDSA signatures | `pkg/ecc` | Implemented |
| Incremental HMAC-SHA256 | `pkg/incrementalmac` | Implemented |
| Kyber-1024 KEM | `pkg/kem` | Implemented |
| ML-KEM-768 and ML-KEM-1024 (NIST FIPS 203) | `pkg/kem` | Implemented |
| Argon2id PIN hashing | `pkg/accountkeys` | Implemented |
| **Protocol layers** | | |
| PQXDH key agreement | `pkg/session` | Implemented |
| X3DH key agreement | `pkg/session` | Not supported: X3DH messages and bundles without a Kyber pre-key are rejected, as in Rust |
| Double Ratchet | `pkg/ratchet` | Implemented |
| SPQR (Sparse Post-Quantum Ratchet) | `pkg/spqr` | Implemented; `pkg/session` uses it without an ML-KEM Braid, so its sessions have no [post-quantum post-compromise security](docs/architecture/security-model.md#post-compromise-security) |
| ML-KEM Braid SCKA (11-state machine) | `pkg/mlkembraid` | Implemented |
| Triple Ratchet (EC + PQ hybrid) | `pkg/tripleratchet` | Implemented |
| SenderKey group messaging | `pkg/groups` | Implemented |
| Sealed Sender v1 | `pkg/sealed` | Implemented |
| Sealed Sender v2 | `pkg/sealed` | Implemented |
| **Application layer** | | |
| Message backup encryption | `pkg/backup` | Implemented |
| Secure Value Recovery v4 | `pkg/svr` | Implemented |
| Sesame multi-device sessions | `pkg/sesame` | Implemented |
| Safety number fingerprints | `pkg/fingerprint` | Implemented |
| Device transfer (RSA + X.509) | `pkg/devicetransfer` | Implemented |
| Media sanitization (MP4/WebP) | `pkg/media` | Implemented |
| JPEG/PNG sanitization, GIF validation | `pkg/media/goextensions` | Implemented (Go only) |
| Username generation + ZK proofs | `pkg/usernames` | Implemented |
| **Attestation and networking** | | |
| SGX/DCAP attestation | `pkg/attest` | Implemented |
| Noise NK / NKhfs handshake | `pkg/attest` | Implemented |
| Network layer types and interfaces | `pkg/net` | Implemented |
| **Zero-knowledge** | | |
| Chase-Perrin-Zaverucha credentials | `pkg/zkcredential` | Implemented |
| ZK groups (auth, profiles, receipts) | `pkg/zkgroup` | Implemented |
| Group send endorsements | `pkg/zkgroup` | Implemented |
| Poksho proofs and stateful hash object | `pkg/poksho` | Implemented |
| Key transparency (VRF + Merkle) | `pkg/keytrans` | Implemented |

## Examples

The `examples/` directory contains three programs. Run one from a checkout with
`go run ./examples/<name>/`:

- **`simple-session`**: Alice sends Bob one encrypted message over a PQXDH session
- **`sealed-sender`**: message delivery with Sealed Sender v1, which hides the sender from the server
- **`group-messaging`**: Alice sends a SenderKey group message to Bob and Charlie

## Documentation

[docs/README.md](docs/README.md) indexes every document. Each feature has its own folder under `docs/`:

| Topic | Folders under `docs/` |
|---|---|
| Protocol | `message-types`, `serialization`, `sealed-sender` |
| Sessions | `session-setup`, `session-cipher`, `session-facade`, `state-and-stores`, `sesame` |
| Groups | `sender-key-groups` |
| Post-quantum | `triple-ratchet`, `spqr`, `mlkem-braid` |
| Crypto | `crypto-primitives`, `kem`, `elliptic-curves`, `protected-memory` |
| Identity | `key-transparency`, `fingerprints`, `usernames` |
| Credentials | `poksho`, `zk-credentials`, `zkgroup` |
| Backup and recovery | `message-backup`, `account-keys`, `svr`, `device-transfer`, `media-sanitization` |
| Network | `attestation`, `network-client` |

These cover the whole library:

| Path | Contents |
|---|---|
| `docs/architecture` | Overview, security model, design patterns |
| `docs/FIPS.md` | FIPS 140-3 posture, the `make fips` gate, and its exemption register |
| `docs/maintainer` | Bumping the pinned Rust libsignal commit |
| `docs/references` | Signal specification papers (PDF) |

## Architecture

go-libsignal follows the module layout of Rust libsignal. The commit pinned in `RUST_REV` is the source of truth for every wire format. `tests/interop/fixtures/wire/*.json` are vectors emitted by Rust and consumed by the Go tests. The library does not use cgo: its cryptography comes from the Go standard library, the third-party modules listed under [Dependencies](#dependencies), and Go code in this repository.

## Building and Testing

```bash
# Build
make build

# Unit tests (race detector on)
make test

# Integration tests
make integration-test

# Check the static interop fixtures against their recorded hashes (no Rust toolchain
# required); set LIBSIGNAL_UPSTREAM to a Rust libsignal checkout to compare with it too
make interop-fixtures-check

# Live Rust↔Go tests
make interop-live         # builds the Rust binaries first; requires cargo

# Coverage report and minimums
make coverage

# Linting and static analysis
make lint
make security

# FIPS 140-3 gate
make fips

# Format check, vet, lint, security, unit and property tests, coverage, examples build
# (does not include the integration, interop or FIPS targets)
make ci
```

> The Makefile sets `GOWORK=off`, so a `go.work` file in a parent directory has no effect on these targets.

## Performance

```bash
make bench              # all packages
make bench-pkg/cipher   # one package
```

[bench/baseline.txt](bench/baseline.txt) holds a recorded baseline for the crypto-heavy packages; its header names the toolchain and CPU it was measured on. Compare against it only on the same toolchain and hardware.

## Dependencies

- **filippo.io/edwards25519**: Edwards25519 group operations
- **github.com/cloudflare/circl**: Kyber-1024 KEM (round 3, before FIPS 203)
- **github.com/Eyevinn/mp4ff**: MP4 parsing
- **github.com/flynn/noise**: Noise NK handshakes for attestation (NKhfs is implemented in `pkg/attest`)
- **github.com/gtank/ristretto255**: Ristretto255 group operations for credentials, Poksho, SVR and usernames
- **github.com/jeremyhahn/go-enclave**: locked memory with guard pages and a canary
- **golang.org/x/crypto**: Argon2id, HKDF, Curve25519, ChaCha20-Poly1305
- **golang.org/x/text**: Unicode normalization of PINs
- **google.golang.org/protobuf**: Protocol Buffers serialization
- **pgregory.net/rapid**: property tests only

ML-KEM and HPKE use the standard library (`crypto/mlkem`, `crypto/hpke`).

## Relation to Rust libsignal

This port targets wire-format compatibility with the Rust reference at [signalapp/libsignal](https://github.com/signalapp/libsignal). A few deliberate differences are worth calling out.

### Differences in Go

- **SPQR and ML-KEM Braid in-tree** (`pkg/spqr`, `pkg/mlkembraid`). Rust libsignal takes these from an external crate; Go implements them in this repository.
- **Locked memory for secrets** (`pkg/util/crypto/secret`). Go holds long-lived key material in go-enclave locked memory behind guard pages.
- **Extra media formats** (`pkg/media/goextensions`). JPEG and PNG sanitization and GIF validation are not part of Rust's media crate.

### zkgroup presentation versions

| Presentation | Create | Parse | Verify |
|---|---|---|---|
| Profile key credential V1, V2 | No | Yes | No |
| Expiring profile key credential V3, V4 | Yes | Yes | Yes |
| Auth credential V1 to V3 | No | No | No |
| Auth credential V4 | Yes | Yes | Yes |

Parsing a V1 or V2 presentation does not check its proof. Do not treat a parsed V1 or V2 presentation as authenticated.

### Architectural differences

- **Synchronous store interfaces.** Rust's stores are `async_trait`s; the Go interfaces under `pkg/state/store` are synchronous. Applications that need concurrency should compose goroutines around store methods.
- **Fingerprint constructor shape.** Go uses `NewFingerprint`, `NewDisplay`, `DeserializeScannable`.

## Specifications

- [X3DH Key Agreement Protocol](https://signal.org/docs/specifications/x3dh/)
- [Double Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/)
- [PQXDH Post-Quantum Key Agreement](https://signal.org/docs/specifications/pqxdh/)
- [XEdDSA and VXEdDSA Signatures](https://signal.org/docs/specifications/xeddsa/)
- [ML-KEM Braid Key Exchange](https://signal.org/docs/specifications/mlkem_braid/)
- [Sesame Multi-Device Sessions](https://signal.org/docs/specifications/sesame/)
- [RFC 8452: AES-GCM-SIV Authenticated Encryption](https://tools.ietf.org/html/rfc8452)
- [RFC 5869: HKDF Key Derivation](https://tools.ietf.org/html/rfc5869)

## Project Structure

```
github.com/jeremyhahn/go-libsignal/pkg/
├── accountkeys/           # PIN hashing and account key derivation
├── attest/                # SGX/DCAP attestation and Noise handshakes
├── backup/                # Message backup encryption and key derivation
├── cipher/                # AES-CBC, AES-CTR, AES-GCM, AES-256-GCM-SIV, HPKE
├── crypto/                # Elligator map, key operation interfaces
├── devicetransfer/        # Device-to-device transfer with X.509
├── ecc/                   # Elliptic curve operations (Curve25519, XEdDSA, VXEdDSA)
├── fingerprint/           # Safety number generation
├── groups/                # SenderKey group messaging
├── incrementalmac/        # Streaming HMAC-SHA256
├── kdf/                   # HKDF key derivation
├── kem/                   # Kyber-1024, ML-KEM-768 and ML-KEM-1024
├── keys/                  # Key types (chain, identity, message, prekey, root, session)
├── keytrans/              # Key transparency (VRF, Merkle trees)
├── logger/                # Optional debug logging
├── media/                 # Media sanitization
├── mlkembraid/            # ML-KEM Braid SCKA protocol (11-state machine)
├── net/                   # Network layer types and interfaces
├── poksho/                # Zero-knowledge proofs and SHO
├── proto/                 # Protocol Buffers definitions and generated code
├── protocol/              # Core protocol types and messages
├── ratchet/               # Double Ratchet implementation
├── sealed/                # Sealed Sender v1 and v2
├── serialize/             # Serialization interfaces (JSON, Protobuf)
├── sesame/                # Multi-device session management
├── session/               # Session cipher and builder
├── sessionmanagement/     # High-level encrypt/decrypt facade
├── spqr/                  # Sparse Post-Quantum Ratchet
├── state/                 # Session state storage and records
├── svr/                   # Secure Value Recovery v4
├── tripleratchet/         # EC + PQ hybrid ratcheting
├── usernames/             # Username generation and linking
├── util/                  # Utilities (byte helper, error handling, key generation)
├── zkcredential/          # Anonymous credentials (CPZ)
└── zkgroup/               # Zero-knowledge groups
```

## Security

Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in public issues.

Long-lived key material is held in go-enclave locked memory behind guard pages. MAC checks use constant-time comparison. Signature and VRF verification use variable-time arithmetic on public values. Zeroization of intermediate secrets is best effort: the Go runtime can copy memory. [docs/architecture/security-model.md](docs/architecture/security-model.md) has the details.

## License

GPL-3.0. See [LICENSE](LICENSE). Note: upstream Rust libsignal is AGPL-3.0; this Go port is GPL-3.0 by the maintainer's choice. Downstream users should review both licenses before adopting.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Credits

See [CREDITS.md](CREDITS.md). Adapted from libsignal-protocol-java (Open Whisper Systems / Signal Messenger, LLC) and Rust libsignal (Signal Messenger, LLC). Signal Protocol design by Moxie Marlinspike and Trevor Perrin.
