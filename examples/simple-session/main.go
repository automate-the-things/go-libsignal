// Package main demonstrates a minimal Alice-to-Bob single-message exchange
// using the Signal Protocol X3DH key agreement and Double Ratchet encryption.
//
// Flow:
//  1. Generate identity key pairs and pre-key bundles for Alice and Bob.
//  2. Alice builds a session by processing Bob's pre-key bundle (X3DH).
//  3. Alice encrypts "Hello, Bob!" producing a PreKeySignalMessage.
//  4. Bob decrypts the PreKeySignalMessage with DecryptPreKeyMessage, which
//     stores his side of the session and consumes the pre-keys only after the
//     message decrypts.
//
// Run: GOWORK=off go run ./examples/simple-session/
package main

import (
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

// ---- in-memory store implementations ----

type memIdentityStore struct {
	keyPair        *identity.KeyPair
	registrationID uint32
	trusted        map[string]*identity.Key
}

func newMemIdentityStore(kp *identity.KeyPair, regID uint32) *memIdentityStore {
	return &memIdentityStore{keyPair: kp, registrationID: regID, trusted: make(map[string]*identity.Key)}
}

func (s *memIdentityStore) GetIdentityKeyPair() *identity.KeyPair { return s.keyPair }
func (s *memIdentityStore) GetLocalRegistrationId() uint32        { return s.registrationID }
func (s *memIdentityStore) SaveIdentity(addr *protocol.SignalAddress, key *identity.Key) (store.IdentityChange, error) {
	prev, existed := s.trusted[addr.String()]
	s.trusted[addr.String()] = key
	if existed && prev != key {
		return store.IdentityChangeReplacedExisting, nil
	}
	return store.IdentityChangeNewOrUnchanged, nil
}
func (s *memIdentityStore) IsTrustedIdentity(addr *protocol.SignalAddress, key *identity.Key, _ store.Direction) (bool, error) {
	t := s.trusted[addr.String()]
	return t == nil || t.Fingerprint() == key.Fingerprint(), nil
}
func (s *memIdentityStore) GetIdentity(addr *protocol.SignalAddress) (*identity.Key, error) {
	return s.trusted[addr.String()], nil
}

type memPreKeyStore struct{ store map[uint32]*record.PreKey }

func newMemPreKeyStore() *memPreKeyStore {
	return &memPreKeyStore{store: make(map[uint32]*record.PreKey)}
}
func (s *memPreKeyStore) LoadPreKey(id uint32) (*record.PreKey, error)  { return s.store[id], nil }
func (s *memPreKeyStore) StorePreKey(id uint32, r *record.PreKey) error { s.store[id] = r; return nil }
func (s *memPreKeyStore) ContainsPreKey(id uint32) (bool, error) {
	_, ok := s.store[id]
	return ok, nil
}

// RemovePreKey deletes a consumed one-time pre-key and releases its locked
// private key.
func (s *memPreKeyStore) RemovePreKey(id uint32) error {
	r := s.store[id]
	delete(s.store, id)
	if r != nil {
		r.KeyPair().ZeroizePrivateKey()
	}
	return nil
}

type memSignedPreKeyStore struct {
	store map[uint32]*record.SignedPreKey
}

func newMemSignedPreKeyStore() *memSignedPreKeyStore {
	return &memSignedPreKeyStore{store: make(map[uint32]*record.SignedPreKey)}
}
func (s *memSignedPreKeyStore) LoadSignedPreKey(id uint32) (*record.SignedPreKey, error) {
	return s.store[id], nil
}
func (s *memSignedPreKeyStore) LoadSignedPreKeys() ([]*record.SignedPreKey, error) {
	var out []*record.SignedPreKey
	for _, v := range s.store {
		out = append(out, v)
	}
	return out, nil
}
func (s *memSignedPreKeyStore) StoreSignedPreKey(id uint32, r *record.SignedPreKey) error {
	s.store[id] = r
	return nil
}
func (s *memSignedPreKeyStore) ContainsSignedPreKey(id uint32) (bool, error) {
	_, ok := s.store[id]
	return ok, nil
}
func (s *memSignedPreKeyStore) RemoveSignedPreKey(id uint32) error { delete(s.store, id); return nil }

type memSessionStore struct {
	sessions   map[string]*record.Session // the store's own copies
	lent       map[string]*record.Session // the copy the last LoadSession handed out
	serializer *serialize.Serializer
}

func newMemSessionStore(sr *serialize.Serializer) *memSessionStore {
	return &memSessionStore{
		sessions:   make(map[string]*record.Session),
		lent:       make(map[string]*record.Session),
		serializer: sr,
	}
}

// LoadSession returns a copy: the cipher changes the loaded record before it
// stores it, also in a call that then fails. The call that loaded the
// previous copy for this address has returned, so the store releases it now.
func (s *memSessionStore) LoadSession(addr *protocol.SignalAddress) (*record.Session, error) {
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

func (s *memSessionStore) GetSubDeviceSessions(_ string) ([]uint32, error) { return nil, nil }

// StoreSession keeps its own copy, so the caller's record stays separate, and
// releases the entry it replaces. The caller may still use its record.
func (s *memSessionStore) StoreSession(addr *protocol.SignalAddress, r *record.Session) error {
	c, err := r.Copy()
	if err != nil {
		return err
	}
	s.sessions[addr.String()].Destroy()
	s.sessions[addr.String()] = c
	return nil
}

func (s *memSessionStore) ContainsSession(addr *protocol.SignalAddress) (bool, error) {
	_, ok := s.sessions[addr.String()]
	return ok, nil
}

func (s *memSessionStore) DeleteSession(addr *protocol.SignalAddress) error {
	s.sessions[addr.String()].Destroy()
	delete(s.sessions, addr.String())
	return nil
}

func (s *memSessionStore) DeleteAllSessions() error {
	for _, r := range s.sessions {
		r.Destroy()
	}
	s.sessions = make(map[string]*record.Session)
	return nil
}

type memKyberPreKeyStore struct {
	store map[uint32]*record.KyberPreKey
}

func newMemKyberPreKeyStore() *memKyberPreKeyStore {
	return &memKyberPreKeyStore{store: make(map[uint32]*record.KyberPreKey)}
}

// LoadKyberPreKey reports a missing key with store.ErrStoreNotFound.
func (s *memKyberPreKeyStore) LoadKyberPreKey(id uint32) (*record.KyberPreKey, error) {
	r, ok := s.store[id]
	if !ok {
		return nil, &store.ErrStoreNotFound{Op: "LoadKyberPreKey", ID: id}
	}
	return r, nil
}
func (s *memKyberPreKeyStore) StoreKyberPreKey(id uint32, r *record.KyberPreKey) error {
	s.store[id] = r
	return nil
}

// MarkKyberPreKeyUsed treats every key as one-time: it deletes the record and
// releases its locked private key.
func (s *memKyberPreKeyStore) MarkKyberPreKeyUsed(id uint32, _ uint32, _ ecc.ECPublicKeyable) error {
	r := s.store[id]
	delete(s.store, id)
	if r != nil {
		r.Destroy()
	}
	return nil
}
func (s *memKyberPreKeyStore) ContainsKyberPreKey(id uint32) (bool, error) {
	_, ok := s.store[id]
	return ok, nil
}

// noopKyberSerializer satisfies record.KyberPreKeySerializer for in-memory use only.
type noopKyberSerializer struct{}

func (n *noopKyberSerializer) Serialize(_ *record.KyberPreKeyStructure) ([]byte, error) {
	return nil, nil
}
func (n *noopKyberSerializer) Deserialize(_ []byte) (*record.KyberPreKeyStructure, error) {
	return nil, nil
}

// ---- main ----

func main() {
	ser := serialize.NewProtobufSerializer()

	// Generate Alice's key material.
	aliceIdentityKP, err := keyhelper.GenerateIdentityKeyPair()
	if err != nil {
		log.Fatalf("generate Alice identity: %v", err)
	}
	aliceRegID := keyhelper.GenerateRegistrationID()
	// Address binding needs Service IDs and device IDs from 1 to 127. With
	// other names the messages carry no addresses.
	aliceAddress := protocol.NewSignalAddress("00000000-0000-4000-8000-00000000000a", 1)

	// Generate Bob's key material.
	bobIdentityKP, err := keyhelper.GenerateIdentityKeyPair()
	if err != nil {
		log.Fatalf("generate Bob identity: %v", err)
	}
	bobRegID := keyhelper.GenerateRegistrationID()
	bobAddress := protocol.NewSignalAddress("00000000-0000-4000-8000-00000000000b", 1)

	bobPreKeys, err := keyhelper.GeneratePreKeys(0, 1, ser.PreKeyRecord)
	if err != nil {
		log.Fatalf("generate Bob pre-keys: %v", err)
	}
	bobSignedPreKey, err := keyhelper.GenerateSignedPreKey(bobIdentityKP, 0, ser.SignedPreKeyRecord)
	if err != nil {
		log.Fatalf("generate Bob signed pre-key: %v", err)
	}
	bobKyberPreKey, err := keyhelper.GenerateKyberPreKey(bobIdentityKP.PrivateKey(), 1, &noopKyberSerializer{})
	if err != nil {
		log.Fatalf("generate Bob kyber pre-key: %v", err)
	}

	// Set up Alice's stores.
	aliceSessionStore := newMemSessionStore(ser)
	alicePreKeyStore := newMemPreKeyStore()
	aliceSignedPreKeyStore := newMemSignedPreKeyStore()
	aliceIdentityStore := newMemIdentityStore(aliceIdentityKP, aliceRegID)
	aliceKyberStore := newMemKyberPreKeyStore()

	// Set up Bob's stores and populate with his keys.
	bobSessionStore := newMemSessionStore(ser)
	bobPreKeyStore := newMemPreKeyStore()
	bobSignedPreKeyStore := newMemSignedPreKeyStore()
	bobIdentityStore := newMemIdentityStore(bobIdentityKP, bobRegID)
	bobKyberStore := newMemKyberPreKeyStore()

	if err := bobPreKeyStore.StorePreKey(
		bobPreKeys[0].ID().Value,
		record.NewPreKey(bobPreKeys[0].ID().Value, bobPreKeys[0].KeyPair(), ser.PreKeyRecord),
	); err != nil {
		log.Fatalf("store Bob pre-key: %v", err)
	}
	if err := bobSignedPreKeyStore.StoreSignedPreKey(
		bobSignedPreKey.ID(),
		record.NewSignedPreKey(bobSignedPreKey.ID(), bobSignedPreKey.Timestamp(),
			bobSignedPreKey.KeyPair(), bobSignedPreKey.Signature(), ser.SignedPreKeyRecord),
	); err != nil {
		log.Fatalf("store Bob signed pre-key: %v", err)
	}
	if err := bobKyberStore.StoreKyberPreKey(1, bobKyberPreKey); err != nil {
		log.Fatalf("store Bob kyber pre-key: %v", err)
	}

	// Alice builds a session toward Bob by processing Bob's pre-key bundle.
	aliceBuilder := session.NewBuilderWithKyber(
		aliceSessionStore, alicePreKeyStore, aliceSignedPreKeyStore,
		aliceIdentityStore, aliceKyberStore, bobAddress, ser,
	)
	bobBundle := prekey.NewBundleWithKyber(
		bobRegID, bobAddress.DeviceID(),
		bobPreKeys[0].ID(),
		bobSignedPreKey.ID(),
		bobPreKeys[0].KeyPair().PublicKey(),
		bobSignedPreKey.KeyPair().PublicKey(),
		bobSignedPreKey.Signature(),
		bobIdentityKP.PublicKey(),
		&optional.Uint32{Value: 1},
		bobKyberPreKey.PublicKey(),
		bobKyberPreKey.Signature(),
	)
	if err := aliceBuilder.ProcessBundle(bobBundle); err != nil {
		log.Fatalf("Alice ProcessBundle: %v", err)
	}

	// Alice encrypts "Hello, Bob!". Passing Alice's own address as localAddress
	// activates address binding: the SignalMessage carries the sender and
	// recipient addresses (field 6). The deprecated two-argument NewCipher
	// sets no local address, so its messages carry no addresses.
	aliceCipher := session.NewCipherWithLocalAddress(aliceBuilder, aliceAddress, bobAddress)
	ciphertext, err := aliceCipher.Encrypt([]byte("Hello, Bob!"))
	if err != nil {
		log.Fatalf("Alice Encrypt: %v", err)
	}
	ciphertextBytes, err := ciphertext.Serialize()
	if err != nil {
		log.Fatalf("serialize ciphertext: %v", err)
	}

	// Deserialize as a PreKeySignalMessage (first message always is one).
	preKeyMsg, err := protocol.NewPreKeySignalMessageFromBytes(
		ciphertextBytes, ser.PreKeySignalMessage, ser.SignalMessage,
	)
	if err != nil {
		log.Fatalf("deserialize PreKeySignalMessage: %v", err)
	}

	// The cipher accepts a message without addresses after the MAC check
	// alone, so a receiver that requires the binding checks for it first.
	if len(preKeyMsg.WhisperMessage().Addresses()) == 0 {
		log.Fatalf("message carries no addresses")
	}

	// Bob's builder sets up the session from the PreKeySignalMessage.
	bobBuilder := session.NewBuilderWithKyber(
		bobSessionStore, bobPreKeyStore, bobSignedPreKeyStore,
		bobIdentityStore, bobKyberStore, aliceAddress, ser,
	)

	// Bob decrypts, likewise bound to his own address. DecryptPreKeyMessage
	// stores the session and consumes the pre-keys only after the message
	// decrypts, so a message that fails to decrypt leaves them in place.
	bobCipher := session.NewCipherWithLocalAddress(bobBuilder, bobAddress, aliceAddress)
	plaintext, deferred, err := bobCipher.DecryptPreKeyMessage(bobBuilder, preKeyMsg)
	// The store keeps its own copy of the new session: release the caller's.
	// The actions also come back when a step after StoreSession failed.
	if deferred != nil {
		deferred.SessionRecord.Destroy()
	}
	if err != nil {
		log.Fatalf("Bob DecryptPreKeyMessage: %v", err)
	}

	fmt.Printf("Alice -> Bob: %s\n", plaintext)
}
