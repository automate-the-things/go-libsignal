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
type SenderKey interface {
	StoreSenderKey(senderKeyName *protocol.SenderKeyName, keyRecord *record.SenderKey) error
	LoadSenderKey(senderKeyName *protocol.SenderKeyName) (*record.SenderKey, error)
}
