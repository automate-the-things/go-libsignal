// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import (
	"testing"
)

// --- decodeRaftGroupConfig: truncated length-delimited field ---

func TestDecodeRaftGroupConfig_TruncatedLengthDelimited(t *testing.T) {
	// Wire type 2 (length-delimited), field 10: tag = (10<<3)|2 = 0x52
	// Follow with a truncated varint (0x80 without continuation)
	data := []byte{0x52, 0x80}
	_, err := decodeRaftGroupConfig(data)
	if err == nil {
		t.Fatal("expected error for truncated length in length-delimited field")
	}
}

// --- newHandshakeWithClaims: bad public key ---

func TestNewHandshakeWithClaims_BadPublicKey(t *testing.T) {
	claims := &Claims{PublicKey: []byte{0x01}, Custom: make(map[string][]byte)}
	_, err := newHandshakeWithClaims(claims, PreQuantum)
	if err == nil {
		t.Fatal("expected error for bad public key")
	}
}
