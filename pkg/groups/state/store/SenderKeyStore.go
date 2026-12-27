package store

import (
	"github.com/jeremyhahn/go-libsignal/pkg/groups/state/record"
	"github.com/jeremyhahn/go-libsignal/pkg/protocol"
)

// SenderKey is the interface for storing and retrieving sender key records.
// Both methods return errors to match the Rust reference SenderKeyStore trait,
// which returns Result<()> and Result<Option<SenderKeyRecord>> respectively.
//
// Who releases a record: the library never releases a record that
// LoadSenderKey returned or that it passed to StoreSenderKey, because it
// cannot tell a record the store keeps from a copy. A store that hands out a
// record it does not keep, for example one decoded with NewSenderKeyFromBytes,
// calls Destroy on it once the call that loaded it has returned. Calls for one
// sender key name run one at a time, so the next LoadSenderKey for that name
// is a safe point. A store that keeps records in memory calls Destroy on an
// entry it replaces with a different record. GroupCipher passes the record
// LoadSenderKey returned back to StoreSenderKey, so such a store must not
// call Destroy when the entry is the record it is given.
type SenderKey interface {
	StoreSenderKey(senderKeyName *protocol.SenderKeyName, keyRecord *record.SenderKey) error
	LoadSenderKey(senderKeyName *protocol.SenderKeyName) (*record.SenderKey, error)
}
