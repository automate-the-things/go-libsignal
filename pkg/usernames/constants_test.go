package usernames

import (
	"testing"
)

func TestBasePointsInitialized(t *testing.T) {
	for i, bp := range basePoints {
		if bp == nil {
			t.Fatalf("basePoints[%d] is nil; init() did not run properly", i)
		}
	}
}

func TestDiscriminatorRangesValid(t *testing.T) {
	for i, r := range discriminatorRanges {
		if r.Start >= r.End {
			t.Errorf("discriminatorRange[%d]: Start(%d) >= End(%d)", i, r.Start, r.End)
		}
	}
}
