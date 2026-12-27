package store

import (
	"github.com/jeremyhahn/go-libsignal/pkg/groups/state/record"
	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
)

// SenderKey is the interface for storing and retrieving sender key records.
// Both methods return errors to match the Rust reference SenderKeyStore trait,
// which returns Result<()> and Result<Option<SenderKeyRecord>> respectively.
// LoadSenderKey returns a nil record and a nil error when no record is stored
// under the name; the group cipher and session builder rely on that.
//
// Who releases a record: the library never releases a record that
// LoadSenderKey returned or that StoreSenderKey accepted, because it cannot
// tell a record the store keeps from a copy. When LoadSenderKey returns nil,
// GroupSessionBuilder.Create and Process make a new record and pass it to
// StoreSenderKey; once StoreSenderKey has accepted it, it is the store's to
// keep or release. If StoreSenderKey returns an error, the store has kept
// nothing, and the library releases a record it made itself. A store that
// hands out a record it does not keep, for example one decoded with
// NewSenderKeyFromBytes, calls Destroy on it once the call that loaded it has
// returned. A store that keeps its own copy of what StoreSenderKey receives,
// such as the serialized bytes, also calls Destroy on a received record it did
// not hand out, once the call that stored it has returned, and only once if it
// receives that record twice. Calls for one sender key name run one at a time,
// so the next LoadSenderKey for that name is a safe point. A store that keeps
// records in memory calls Destroy on an entry it replaces with a different
// record. GroupCipher passes the record LoadSenderKey returned back to
// StoreSenderKey, so such a store must not call Destroy when the entry is the
// record it is given.
type SenderKey interface {
	StoreSenderKey(senderKeyName *protocol.SenderKeyName, keyRecord *record.SenderKey) error
	LoadSenderKey(senderKeyName *protocol.SenderKeyName) (*record.SenderKey, error)
}
