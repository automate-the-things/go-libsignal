package svr

// This file provides constructors for SVR4 rotation request messages and
// response decoders for the rotation arms of the Request4/Response4 protocol.
//
// Rust libsignal ref: rust/svrb, messages Request4 and Response4

import (
	"google.golang.org/protobuf/proto"

	"github.com/jeremyhahn/go-libsignal/pkg/svr/svrpb"
)

// rotationRequests serializes req and returns n copies of it, one per server.
func rotationRequests(n int, req *svrpb.Request4) ([][]byte, error) {
	if n <= 0 {
		return nil, ErrBadData
	}
	return repeatRequest(n, func() ([]byte, error) { return proto.Marshal(req) })
}

// RotateStart4 represents a v4 SVR rotation-start request set. It sends a
// delta to each server to begin rotating the OPRF key and encryption shares.
//
// Rust libsignal ref: rust/svrb/src/svrb.proto Request4.RotateStart
type RotateStart4 struct {
	// Requests contains one serialized Request4 per server.
	Requests [][]byte
}

// NewRotateStart4 creates rotation-start requests for n servers. Each request
// carries the same version, oprfDelta, and encDelta values. In a real
// protocol flow the deltas would be computed per-server; this constructor
// accepts pre-computed values for symmetry with NewOPRFBackup4.
//
// Rust libsignal ref: rust/svrb/src/svrb.proto Request4.RotateStart
func NewRotateStart4(n int, version uint32, oprfDelta, encDelta []byte) (*RotateStart4, error) {
	requests, err := rotationRequests(n, &svrpb.Request4{
		Inner: &svrpb.Request4_RotateStart_{
			RotateStart: &svrpb.Request4_RotateStart{
				Version:                    version,
				OprfSecretshareDelta:       oprfDelta,
				EncryptionSecretshareDelta: encDelta,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	return &RotateStart4{Requests: requests}, nil
}

// FinalizeRotateStart4 processes server responses to RotateStart requests.
// It verifies that all servers returned OK status.
//
// Rust libsignal ref: rust/svrb/src/svrb.proto Response4.RotateStart
func FinalizeRotateStart4(responses [][]byte) error {
	return finalizeRotation(responses, (*svrpb.Response4).GetRotateStart)
}

// RotateCommit4 represents a v4 SVR rotation-commit request set. Sending it
// makes the new OPRF key permanent on all servers.
//
// Rust libsignal ref: rust/svrb/src/svrb.proto Request4.RotateCommit
type RotateCommit4 struct {
	// Requests contains one serialized Request4 per server.
	Requests [][]byte
}

// NewRotateCommit4 creates rotation-commit requests for n servers.
//
// Rust libsignal ref: rust/svrb/src/svrb.proto Request4.RotateCommit
func NewRotateCommit4(n int, version uint32) (*RotateCommit4, error) {
	requests, err := rotationRequests(n, &svrpb.Request4{
		Inner: &svrpb.Request4_RotateCommit_{
			RotateCommit: &svrpb.Request4_RotateCommit{
				Version: version,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	return &RotateCommit4{Requests: requests}, nil
}

// FinalizeRotateCommit4 processes server responses to RotateCommit requests.
// It verifies that all servers returned OK status.
//
// Rust libsignal ref: rust/svrb/src/svrb.proto Response4.RotateCommit
func FinalizeRotateCommit4(responses [][]byte) error {
	return finalizeRotation(responses, (*svrpb.Response4).GetRotateCommit)
}

// RotateRollback4 represents a v4 SVR rotation-rollback request set. Sending
// it aborts a previously started rotation and reverts to the prior OPRF key.
//
// Rust libsignal ref: rust/svrb/src/svrb.proto Request4.RotateRollback
type RotateRollback4 struct {
	// Requests contains one serialized Request4 per server.
	Requests [][]byte
}

// NewRotateRollback4 creates rotation-rollback requests for n servers.
//
// Rust libsignal ref: rust/svrb/src/svrb.proto Request4.RotateRollback
func NewRotateRollback4(n int, version uint32) (*RotateRollback4, error) {
	requests, err := rotationRequests(n, &svrpb.Request4{
		Inner: &svrpb.Request4_RotateRollback_{
			RotateRollback: &svrpb.Request4_RotateRollback{
				Version: version,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	return &RotateRollback4{Requests: requests}, nil
}

// FinalizeRotateRollback4 processes server responses to RotateRollback
// requests. It verifies that all servers returned OK status.
//
// Rust libsignal ref: rust/svrb/src/svrb.proto Response4.RotateRollback
func FinalizeRotateRollback4(responses [][]byte) error {
	return finalizeRotation(responses, (*svrpb.Response4).GetRotateRollback)
}

// finalizeRotation is the shared finalization logic for all rotation arms. It
// parses each response, takes the expected arm with getArm and checks for OK.
// A response without that arm, or without a status in it, is ErrBadResponse.
func finalizeRotation[T interface {
	GetStatus() svrpb.Response4_Status
}](responses [][]byte, getArm func(*svrpb.Response4) T) error {
	if len(responses) == 0 {
		return ErrBadData
	}
	for _, b := range responses {
		resp := &svrpb.Response4{}
		if err := proto.Unmarshal(b, resp); err != nil {
			return ErrBadData
		}
		// GetStatus also returns UNSET when the arm is missing.
		status := getArm(resp).GetStatus()
		if status == svrpb.Response4_UNSET {
			return ErrBadResponse
		}
		if err := checkStatus(status); err != nil {
			return err
		}
	}
	return nil
}
