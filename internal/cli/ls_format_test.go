package cli

import (
	"strings"
	"testing"
)

// Sizes come straight from the peer's directory listing, and humanSize indexes
// a fixed unit string with a loop counter. A hostile or buggy peer must not be
// able to drive that index out of range.
func TestHumanSizeHandlesFullUint64Range(t *testing.T) {
	sizes := []uint64{0, 1, 1023, 1024, 1025, 1 << 20, 1 << 30, 1 << 40, 1 << 50, 1 << 60, 1<<64 - 1}
	for shift := 0; shift < 64; shift++ {
		sizes = append(sizes, uint64(1)<<shift, uint64(1)<<shift-1)
	}
	for _, n := range sizes {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("humanSize(%d) panicked: %v", n, r)
				}
			}()
			got := humanSize(n)
			if got == "" {
				t.Errorf("humanSize(%d) returned an empty string", n)
			}
			if strings.ContainsRune(got, '\x00') {
				t.Errorf("humanSize(%d) = %q contains NUL", n, got)
			}
		}()
	}
}

func TestHumanSizeKnownValues(t *testing.T) {
	for _, tc := range []struct {
		in   uint64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1023, "1023 B"},
		{1024, "1.0 KiB"},
		{1536, "1.5 KiB"},
		{1 << 20, "1.0 MiB"},
		{1 << 30, "1.0 GiB"},
		{1 << 40, "1.0 TiB"},
		{1 << 50, "1.0 PiB"},
		{1 << 60, "1.0 EiB"},
		{1<<64 - 1, "16.0 EiB"},
	} {
		if got := humanSize(tc.in); got != tc.want {
			t.Errorf("humanSize(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHumanTimeZeroIsBlank(t *testing.T) {
	if got := humanTime(0); got != "" {
		t.Errorf("humanTime(0) = %q, want empty", got)
	}
	if got := humanTime(1700000000); got == "" {
		t.Errorf("humanTime(1700000000) returned empty")
	}
}
