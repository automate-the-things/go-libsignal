package record

import "testing"

// TestSessionDestroyReleasesCurrentAndArchivedStates checks that the public
// cleanup method releases the guarded memory of the current state and of
// every archived state, and leaves the record without states.
func TestSessionDestroyReleasesCurrentAndArchivedStates(t *testing.T) {
	current := testState(t, 0x51)
	archived := testState(t, 0x61)
	session := &Session{sessionState: current, previousStates: []*State{archived, nil}}

	currentPrivate := current.senderChain.senderRatchetKeyPair.PrivateKey().(interface{ IsDestroyed() bool })
	archivedPrivate := archived.senderChain.senderRatchetKeyPair.PrivateKey().(interface{ IsDestroyed() bool })
	currentRoot, archivedRoot := current.rootKey, archived.rootKey

	session.Destroy()

	if !currentPrivate.IsDestroyed() || !released(currentRoot.Bytes) {
		t.Error("current state was left in locked memory")
	}
	if !archivedPrivate.IsDestroyed() || !released(archivedRoot.Bytes) {
		t.Error("archived state was left in locked memory")
	}
	if session.SessionState() != nil || len(session.PreviousSessionStates()) != 0 {
		t.Error("a destroyed record still holds states")
	}
}

// TestSessionDestroyIsIdempotentAndNilSafe checks that Destroy can be called
// twice and on a nil record.
func TestSessionDestroyIsIdempotentAndNilSafe(t *testing.T) {
	session := &Session{sessionState: testState(t, 0x71)}
	session.Destroy()
	session.Destroy()

	var nilSession *Session
	nilSession.Destroy()
}
