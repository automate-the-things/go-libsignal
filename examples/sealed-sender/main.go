// Package main demonstrates a Sealed Sender V1 message from Alice to Bob.
//
// Flow:
//  1. Generate a trust root key pair (simulates the Signal server root of trust).
//  2. Generate a server certificate signed by the trust root.
//  3. Generate identity keys for Alice (sender) and Bob (recipient).
//  4. Alice establishes a session with Bob via X3DH (ProcessBundle).
//  5. Create a SenderCertificate for Alice, signed by the server key.
//  6. Alice encrypts using SealedSenderEncrypt — Bob's identity is hidden from the server.
//  7. Bob decrypts using SealedSenderDecryptWithKyber and recovers the plaintext + sender UUID.
//
// SealedSenderDecryptWithKyber returns no DeferredActions, so the session
// store keeps the record StoreSession receives as its entry (see
// memSessionStore and store.Session).
//
// Run: GOWORK=off go run ./examples/sealed-sender/
package main

import (
	"fmt"
	"log"

	"github.com/jeremyhahn/go-libsignal/pkg/ecc"
	"github.com/jeremyhahn/go-libsignal/pkg/keys/identity"
	"github.com/jeremyhahn/go-libsignal/pkg/keys/prekey"
	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
	"github.com/jeremyhahn/go-libsignal/pkg/sealed"
	"github.com/jeremyhahn/go-libsignal/pkg/serialize"
	"github.com/jeremyhahn/go-libsignal/pkg/session"
	"github.com/jeremyhahn/go-libsignal/pkg/state/record"
	"github.com/jeremyhahn/go-libsignal/pkg/state/store"
	"github.com/jeremyhahn/go-libsignal/pkg/util/keyhelper"
	"github.com/jeremyhahn/go-libsignal/pkg/util/optional"
)

// ---- in-memory stores ----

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

// GetIdentityKey implements the optional sessionIdentityStore interface used
// internally by SealedSenderDecryptToUSMC to look up remote identity keys.
func (s *memIdentityStore) GetIdentityKey(addr *protocol.SignalAddress) (ecc.ECPublicKeyable, error) {
	k := s.trusted[addr.String()]
	if k != nil {
		return k.PublicKey(), nil
	}
	return nil, nil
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

// memSessionStore is the kind of session store that suits every entry point,
// among them sealed.SealedSenderDecrypt and SealedSenderDecryptWithKyber, which
// return no DeferredActions (see store.Session). It keeps the record
// StoreSession receives as its entry and hands out copies from LoadSession.
// It releases, once each, the entry StoreSession replaces or DeleteSession
// removes, and the copy LoadSession handed out once nobody holds it any more.
type memSessionStore struct {
	sessions   map[string]*record.Session // the store's entries
	lent       map[string]*record.Session // the copy the last LoadSession handed out
	serializer *serialize.Serializer

	// released, if set, is told of each record the store releases.
	released func(*record.Session)
}

func newMemSessionStore(sr *serialize.Serializer) *memSessionStore {
	return &memSessionStore{
		sessions:   make(map[string]*record.Session),
		lent:       make(map[string]*record.Session),
		serializer: sr,
	}
}

// release calls Destroy on a record nobody holds any more.
func (s *memSessionStore) release(r *record.Session) {
	if r == nil {
		return
	}
	if s.released != nil {
		s.released(r)
	}
	r.Destroy()
}

// LoadSession returns a copy: the cipher changes the loaded record before it
// stores it, also in a call that then fails. Calls for one address run one at
// a time, so the call that loaded the previous copy for this address has
// returned. If that copy was not stored, nobody holds it and the store
// releases it now.
func (s *memSessionStore) LoadSession(addr *protocol.SignalAddress) (*record.Session, error) {
	key := addr.String()
	s.release(s.lent[key])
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

// StoreSession keeps r as the entry for addr and releases the entry it
// replaces. When r is the copy LoadSession handed out, it is now the entry and
// no longer a copy to release. From here on r is the store's: the caller must
// not change it or call Destroy on it.
func (s *memSessionStore) StoreSession(addr *protocol.SignalAddress, r *record.Session) error {
	key := addr.String()
	if s.lent[key] == r {
		delete(s.lent, key)
	}
	if old := s.sessions[key]; old != r {
		s.release(old)
	}
	s.sessions[key] = r
	return nil
}

func (s *memSessionStore) ContainsSession(addr *protocol.SignalAddress) (bool, error) {
	_, ok := s.sessions[addr.String()]
	return ok, nil
}

func (s *memSessionStore) DeleteSession(addr *protocol.SignalAddress) error {
	key := addr.String()
	s.release(s.sessions[key])
	delete(s.sessions, key)
	return nil
}

func (s *memSessionStore) DeleteAllSessions() error {
	for key, r := range s.sessions {
		s.release(r)
		delete(s.sessions, key)
	}
	return nil
}

// close releases every entry and every copy still counted as handed out. Call
// it once no call that uses the store is running.
func (s *memSessionStore) close() {
	_ = s.DeleteAllSessions()
	for key, r := range s.lent {
		s.release(r)
		delete(s.lent, key)
	}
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

// noopKyberSerializer satisfies record.KyberPreKeySerializer for in-memory use.
type noopKyberSerializer struct{}

func (n *noopKyberSerializer) Serialize(_ *record.KyberPreKeyStructure) ([]byte, error) {
	return nil, nil
}
func (n *noopKyberSerializer) Deserialize(_ []byte) (*record.KyberPreKeyStructure, error) {
	return nil, nil
}

// party holds the stores and address of one user.
type party struct {
	uuid          string
	address       *protocol.SignalAddress
	sessions      store.Session
	identity      *memIdentityStore
	preKeys       *memPreKeyStore
	signedPreKeys *memSignedPreKeyStore
	kyber         *memKyberPreKeyStore
}

// demo holds the server keys and the two parties.
type demo struct {
	trustRoot  *ecc.ECKeyPair
	serverKey  *ecc.ECKeyPair
	serverCert *sealed.ServerCertificate
	alice, bob *party
}

func newParty(uuid string, kp *identity.KeyPair, regID uint32, sessions store.Session) *party {
	return &party{
		uuid:          uuid,
		address:       protocol.NewSignalAddress(uuid, 1),
		sessions:      sessions,
		identity:      newMemIdentityStore(kp, regID),
		preKeys:       newMemPreKeyStore(),
		signedPreKeys: newMemSignedPreKeyStore(),
		kyber:         newMemKyberPreKeyStore(),
	}
}

// newDemo runs steps 1 to 4: it makes the server keys and the two parties,
// with the session stores it is given, and Alice processes Bob's pre-key
// bundle.
func newDemo(aliceSessions, bobSessions store.Session) (*demo, error) {
	// SealedSenderEncrypt/Decrypt use the protobuf serializer internally.
	ser := serialize.NewProtobufSerializer()

	// --- Step 1: Trust root (simulates the Signal server root key). ---
	trustRootKP, err := ecc.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate trust root: %w", err)
	}

	// --- Step 2: Server certificate signed by the trust root. ---
	serverKP, err := ecc.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate server key pair: %w", err)
	}
	serverCert, err := sealed.NewServerCertificate(1, serverKP.PublicKey(), trustRootKP.PrivateKey())
	if err != nil {
		return nil, fmt.Errorf("NewServerCertificate: %w", err)
	}

	// --- Step 3: Alice and Bob identity keys. ---
	// Address binding needs Service IDs and device IDs from 1 to 127. With
	// other names the inner message carries no addresses.
	aliceKP, err := ecc.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate Alice key pair: %w", err)
	}
	aliceIdentityKP := identity.NewKeyPair(identity.NewKey(aliceKP.PublicKey()), aliceKP.PrivateKey())
	alice := newParty("00000000-0000-4000-8000-00000000000a", aliceIdentityKP,
		keyhelper.GenerateRegistrationID(), aliceSessions)

	bobKP, err := ecc.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate Bob key pair: %w", err)
	}
	bobIdentityKP := identity.NewKeyPair(identity.NewKey(bobKP.PublicKey()), bobKP.PrivateKey())
	bobRegID := keyhelper.GenerateRegistrationID()
	bob := newParty("00000000-0000-4000-8000-00000000000b", bobIdentityKP, bobRegID, bobSessions)

	// --- Step 4: Bob's pre-keys. ---
	bobPreKeys, err := keyhelper.GeneratePreKeys(0, 1, ser.PreKeyRecord)
	if err != nil {
		return nil, fmt.Errorf("generate Bob pre-keys: %w", err)
	}
	bobSignedPreKey, err := keyhelper.GenerateSignedPreKey(bobIdentityKP, 0, ser.SignedPreKeyRecord)
	if err != nil {
		return nil, fmt.Errorf("generate Bob signed pre-key: %w", err)
	}
	bobKyberPreKey, err := keyhelper.GenerateKyberPreKey(bobIdentityKP.PrivateKey(), 1, &noopKyberSerializer{})
	if err != nil {
		return nil, fmt.Errorf("generate Bob kyber pre-key: %w", err)
	}

	if err := bob.preKeys.StorePreKey(
		bobPreKeys[0].ID().Value,
		record.NewPreKey(bobPreKeys[0].ID().Value, bobPreKeys[0].KeyPair(), ser.PreKeyRecord),
	); err != nil {
		return nil, fmt.Errorf("store Bob pre-key: %w", err)
	}
	if err := bob.signedPreKeys.StoreSignedPreKey(
		bobSignedPreKey.ID(),
		record.NewSignedPreKey(bobSignedPreKey.ID(), bobSignedPreKey.Timestamp(),
			bobSignedPreKey.KeyPair(), bobSignedPreKey.Signature(), ser.SignedPreKeyRecord),
	); err != nil {
		return nil, fmt.Errorf("store Bob signed pre-key: %w", err)
	}
	if err := bob.kyber.StoreKyberPreKey(1, bobKyberPreKey); err != nil {
		return nil, fmt.Errorf("store Bob kyber pre-key: %w", err)
	}

	// Alice establishes session with Bob via X3DH (PQXDH).
	aliceBuilder := session.NewBuilderWithKyber(
		alice.sessions, alice.preKeys, alice.signedPreKeys,
		alice.identity, alice.kyber, bob.address, ser,
	)
	bobBundle := prekey.NewBundleWithKyber(
		bobRegID, bob.address.DeviceID(),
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
		return nil, fmt.Errorf("process Bob's bundle: %w", err)
	}

	return &demo{trustRoot: trustRootKP, serverKey: serverKP, serverCert: serverCert, alice: alice, bob: bob}, nil
}

// seal runs steps 5 and 6: the server signs a sender certificate for from,
// and from seals plaintext to to. The recipient's identity is hidden from the
// server.
func (d *demo) seal(from, to *party, plaintext []byte) ([]byte, error) {
	senderCert, err := sealed.NewSenderCertificate(
		from.uuid,
		nil, // no E.164 phone number
		from.identity.GetIdentityKeyPair().PublicKey().PublicKey(),
		from.address.DeviceID(),
		9999999999, // expiration: far future
		d.serverCert,
		d.serverKey.PrivateKey(),
	)
	if err != nil {
		return nil, fmt.Errorf("NewSenderCertificate: %w", err)
	}
	ciphertext, err := sealed.SealedSenderEncrypt(to.address, senderCert, plaintext, from.sessions, from.identity)
	if err != nil {
		return nil, fmt.Errorf("SealedSenderEncrypt: %w", err)
	}
	return ciphertext, nil
}

// open runs step 7: at checks the certificate and decrypts ciphertext.
func (d *demo) open(at *party, ciphertext []byte) (*sealed.SealedSenderDecryptionResult, error) {
	// validationTime=1000 is well within the certificate's expiry (9999999999).
	result, err := sealed.SealedSenderDecryptWithKyber(
		ciphertext,
		d.trustRoot.PublicKey(),
		1000, // validation timestamp (ms since epoch)
		at.uuid, nil, at.address.DeviceID(),
		at.sessions, at.identity,
		at.preKeys, at.signedPreKeys,
		at.kyber,
	)
	if err != nil {
		return nil, fmt.Errorf("SealedSenderDecrypt: %w", err)
	}
	return result, nil
}

// checkBinding reports an error if the pre-key message inside ciphertext
// carries no sender and recipient addresses. The session cipher accepts a
// message without them after the MAC check alone, so a receiver that
// requires the binding checks for it first.
func checkBinding(at *party, ciphertext []byte) error {
	ser := serialize.NewProtobufSerializer()
	usmc, err := sealed.SealedSenderDecryptToUSMC(ciphertext, at.identity)
	if err != nil {
		return fmt.Errorf("SealedSenderDecryptToUSMC: %w", err)
	}
	inner, err := protocol.NewPreKeySignalMessageFromBytes(usmc.Contents(), ser.PreKeySignalMessage, ser.SignalMessage)
	if err != nil {
		return fmt.Errorf("parse inner message: %w", err)
	}
	if len(inner.WhisperMessage().Addresses()) == 0 {
		return fmt.Errorf("inner message carries no addresses")
	}
	return nil
}

// ---- main ----

func main() {
	ser := serialize.NewProtobufSerializer()
	aliceSessions := newMemSessionStore(ser)
	bobSessions := newMemSessionStore(ser)

	d, err := newDemo(aliceSessions, bobSessions)
	if err != nil {
		log.Fatal(err)
	}

	ciphertext, err := d.seal(d.alice, d.bob, []byte("Hello, Bob! This is sealed."))
	if err != nil {
		log.Fatal(err)
	}
	if err := checkBinding(d.bob, ciphertext); err != nil {
		log.Fatal(err)
	}
	result, err := d.open(d.bob, ciphertext)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Bob received from %s: %s\n", result.SenderUUID, result.Message)

	// Nothing uses the stores any more: release what they hold.
	aliceSessions.close()
	bobSessions.close()
}
