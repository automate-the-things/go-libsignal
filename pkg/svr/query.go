package svr

import (
	"math"

	"google.golang.org/protobuf/proto"

	"github.com/jeremyhahn/go-libsignal/pkg/svr/svrpb"
)

// Query4 checks whether a backup exists on the SVR servers and returns the
// minimum number of tries remaining across all servers. The same request is
// sent to every server.
type Query4 struct{}

// Requests returns a serialized query request message suitable for sending to
// one server. Every call returns the same message.
func (Query4) Requests() ([]byte, error) {
	req := &svrpb.Request4{
		Inner: &svrpb.Request4_Query_{
			Query: &svrpb.Request4_Query{},
		},
	}
	return proto.Marshal(req)
}

// RequestsN returns n copies of the query request, one per server.
func (q Query4) RequestsN(n int) ([][]byte, error) {
	return repeatRequest(n, q.Requests)
}

// Finalize processes all server responses and returns the minimum tries
// remaining. It returns ErrBadData if there are no responses or one is
// malformed, and an ErrBadResponseStatus error if one has a non-OK status.
func (Query4) Finalize(responses [][]byte) (uint32, error) {
	return minTriesRemaining(responses, (*svrpb.Response4).GetQuery)
}

// repeatRequest calls request once and returns n separate copies of its message.
func repeatRequest(n int, request func() ([]byte, error)) ([][]byte, error) {
	msg, err := request()
	if err != nil {
		return nil, err
	}
	result := make([][]byte, n)
	for i := range result {
		result[i] = make([]byte, len(msg))
		copy(result[i], msg)
	}
	return result, nil
}

// minTriesRemaining parses each response, takes the expected arm with getArm,
// checks that its status is OK and returns the minimum tries remaining. It
// returns ErrBadData if a response is malformed or does not have that arm.
func minTriesRemaining[T interface {
	comparable
	GetStatus() svrpb.Response4_Status
	GetTriesRemaining() uint32
}](responses [][]byte, getArm func(*svrpb.Response4) T) (uint32, error) {
	if len(responses) == 0 {
		return 0, ErrBadData
	}
	var missing T
	minTries := uint32(math.MaxUint32)
	for _, b := range responses {
		resp := &svrpb.Response4{}
		if err := proto.Unmarshal(b, resp); err != nil {
			return 0, ErrBadData
		}
		arm := getArm(resp)
		if arm == missing {
			return 0, ErrBadData
		}
		if err := checkStatus(arm.GetStatus()); err != nil {
			return 0, err
		}
		minTries = min(minTries, arm.GetTriesRemaining())
	}
	return minTries, nil
}

// checkStatus validates a response status, returning nil for OK and an error
// otherwise.
func checkStatus(s svrpb.Response4_Status) error {
	if s == svrpb.Response4_OK {
		return nil
	}
	return newBadResponseStatusError(ResponseStatus(s))
}
