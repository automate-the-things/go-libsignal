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
// memory should hand out a copy (Copy) in LoadSession and keep its own copy in
// StoreSession, so that a failed call leaves the stored session unchanged.
// Such a store owns both: it calls Destroy on the entry that StoreSession
// replaces or DeleteSession removes, and on each copy it handed out once the
// call that loaded it has returned. Calls for one address run one at a time,
// so the next LoadSession for that address is a safe point. The library
// releases the copies it makes itself, unless it hands them to the caller.
// One exception: when StoreSession returns an error, the library takes it
// that the store kept nothing and releases the record it passed. A store that
// keeps the record it was given must not then return an error.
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
