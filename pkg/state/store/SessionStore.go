package store

import (
	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
	"github.com/jeremyhahn/go-libsignal/pkg/state/record"
)

// Session store is an interface for the persistent storage of session
// state information for remote clients.
//
// Every method returns an error so that storage backend failures propagate
// to callers rather than being silently swallowed. A nil record with a nil
// error from Load methods means "not found"; a nil record with a non-nil
// error means an I/O failure occurred.
//
// Who releases a record: the library never releases a record that
// LoadSession returned or that it passed to StoreSession, because it cannot
// tell a record the store keeps from a copy. A store that keeps records in
// memory should hand out a copy (Copy) in LoadSession, so that a failed call
// leaves the stored session unchanged. It calls Destroy on each copy it
// handed out once the call that loaded it has returned; calls for one address
// run one at a time, so the next LoadSession for that address is a safe
// point. It also calls Destroy on the entry that StoreSession replaces or
// DeleteSession removes, unless that entry is the record it is given.
//
// In StoreSession such a store does one of two things, and which one suits
// depends on the entry point:
//
//   - It keeps the record it receives as its own entry, and stops counting
//     that record as a copy it handed out. This suits every entry point. It
//     is the kind to use with sealed.SealedSenderDecrypt,
//     sealed.SealedSenderDecryptWithKyber and the pre-key message path of
//     package sessionmanagement, which do not return the DeferredActions of
//     Cipher.DecryptPreKeyMessage. Once StoreSession has received the record
//     of a DeferredActions, the record is the store's: the caller must not
//     change it or call Destroy on it.
//   - It keeps its own copy, and the caller keeps the record it passed. This
//     suits Cipher.Encrypt, Cipher.Decrypt, Builder.ProcessBundle, and
//     Builder.Process with DeferredActions.Complete, where the caller calls
//     Destroy on DeferredActions.SessionRecord. Cipher.DecryptPreKeyMessage
//     also returns its DeferredActions with the error when StoreSession
//     succeeded and a later step failed, and the caller releases that record
//     too. This kind does not suit the entry points that return no
//     DeferredActions, the functions named above: there the caller cannot
//     get the passed record back, so that record's guarded memory stays in
//     use until the process ends.
//
// The library releases the copies it makes itself, unless it hands them to
// the caller. One exception: when StoreSession returns an error, the library
// takes it that the store kept nothing and releases only a record it made
// itself: the copy that Builder.Process made, which Cipher.DecryptPreKeyMessage
// passed to StoreSession. The record that LoadSession returned, which
// Cipher.Encrypt, Cipher.Decrypt, Cipher.DecryptAndGetKey and
// Builder.ProcessBundle pass, stays the store's, and after an error from
// DeferredActions.Complete its record stays the caller's. A store that keeps the record it was given must not return an
// error from StoreSession.
//
// Mirrors the Rust libsignal trait SessionStore at
// rust/protocol/src/storage/traits.rs.
type Session interface {
	// LoadSession loads the session record for the given address, or
	// returns (nil, nil) if no session exists.
	LoadSession(address *protocol.SignalAddress) (*record.Session, error)

	// GetSubDeviceSessions returns all sub-device IDs (device ID != 1)
	// that have sessions for the given name.
	GetSubDeviceSessions(name string) ([]uint32, error)

	// StoreSession persists the session record for the given address.
	StoreSession(remoteAddress *protocol.SignalAddress, record *record.Session) error

	// ContainsSession returns true if a session exists for the given address.
	ContainsSession(remoteAddress *protocol.SignalAddress) (bool, error)

	// DeleteSession removes the session for the given address.
	DeleteSession(remoteAddress *protocol.SignalAddress) error

	// DeleteAllSessions removes all stored sessions.
	DeleteAllSessions() error
}
