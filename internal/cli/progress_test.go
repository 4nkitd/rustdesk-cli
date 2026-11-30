package cli

import (
	"strings"
	"testing"
)

// progressSpinner is fed a percentage derived from peer-reported byte counts,
// so it must stay total over the whole int range rather than panicking inside
// strings.Repeat.
func TestProgressSpinnerClampsOutOfRange(t *testing.T) {
	cases := []struct {
		pct    int
		filled int
	}{
		{-1 << 30, 0},
		{-101, 0},
		{-5, 0},
		{-1, 0},
		{0, 0},
		{50, 10},
		{99, 19},
		{100, 20},
		{101, 20},
		{1 << 30, 20},
	}
	for _, tc := range cases {
		var got string
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("progressSpinner(%d) panicked: %v", tc.pct, r)
				}
			}()
			got = progressSpinner(tc.pct)
		}()
		want := "[" + strings.Repeat("=", tc.filled) + strings.Repeat(" ", 20-tc.filled) + "]"
		if got != want {
			t.Errorf("progressSpinner(%d) = %q, want %q", tc.pct, got, want)
		}
		if len(got) != 22 {
			t.Errorf("progressSpinner(%d) width = %d, want 22", tc.pct, len(got))
		}
	}
}
