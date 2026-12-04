// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/chainguard-dev/malcontent/pkg/file"
	"github.com/chainguard-dev/malcontent/pkg/malcontent"
	zip "github.com/klauspost/compress/zip"
)

// TestArchiveBytesCap_HitsLimit verifies Add returns ErrArchiveBytesCap when
// the cumulative Total would exceed MaxBytes.
func TestArchiveBytesCap_HitsLimit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		maxBytes  int64
		writes    []int
		wantIndex int
	}{
		{
			name:      "single write exceeds cap",
			maxBytes:  100,
			writes:    []int{200},
			wantIndex: 0,
		},
		{
			name:      "cumulative writes exceed cap",
			maxBytes:  100,
			writes:    []int{40, 40, 40},
			wantIndex: 2,
		},
		{
			name:      "exact cap boundary writes succeed; next exceeds",
			maxBytes:  100,
			writes:    []int{50, 50, 1},
			wantIndex: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := &file.ArchiveCounter{MaxBytes: tc.maxBytes, InputBytes: 1 << 30}
			firstErrAt := -1
			for i, n := range tc.writes {
				if err := c.Add(n); err != nil {
					if !errors.Is(err, file.ErrArchiveBytesCap) {
						t.Fatalf("write %d: want ErrArchiveBytesCap, got %v", i, err)
					}
					firstErrAt = i
					break
				}
			}
			if firstErrAt != tc.wantIndex {
				t.Fatalf("first error at index %d, want %d", firstErrAt, tc.wantIndex)
			}
		})
	}
}

// TestArchiveRatioCap_HitsLimit verifies Add returns ErrArchiveRatioCap when
// Total exceeds InputBytes * MaxRatio.
func TestArchiveRatioCap_HitsLimit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		inputBytes int64
		maxRatio   float64
		writes     []int
		wantErr    bool
	}{
		{
			name:       "10x ratio against 100 input fires after 1001 bytes",
			inputBytes: 100,
			maxRatio:   10,
			writes:     []int{500, 501},
			wantErr:    true,
		},
		{
			name:       "ratio cap does not fire below threshold",
			inputBytes: 100,
			maxRatio:   10,
			writes:     []int{500, 500},
			wantErr:    false,
		},
		{
			name:       "fractional ratio enforces rather than disabling",
			inputBytes: 1000,
			maxRatio:   0.5,
			writes:     []int{500, 1},
			wantErr:    true,
		},
		{
			name:       "fractional ratio does not fire at exactly the threshold",
			inputBytes: 1000,
			maxRatio:   0.5,
			writes:     []int{500},
			wantErr:    false,
		},
		{
			name:       "non-integer ratio fires at 2.5x not 2x",
			inputBytes: 100,
			maxRatio:   2.5,
			writes:     []int{200, 51},
			wantErr:    true,
		},
		{
			name:       "non-integer ratio does not fire below 2.5x",
			inputBytes: 100,
			maxRatio:   2.5,
			writes:     []int{200, 50},
			wantErr:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := &file.ArchiveCounter{MaxRatio: tc.maxRatio, InputBytes: tc.inputBytes}
			var lastErr error
			for _, n := range tc.writes {
				if err := c.Add(n); err != nil {
					lastErr = err
					break
				}
			}
			if tc.wantErr {
				if lastErr == nil {
					t.Fatalf("err: got = nil, want = ErrArchiveRatioCap")
				}
				if !errors.Is(lastErr, file.ErrArchiveRatioCap) {
					t.Fatalf("want ErrArchiveRatioCap, got %v", lastErr)
				}
				return
			}
			if lastErr != nil {
				t.Fatalf("err: got = %v, want = nil", lastErr)
			}
		})
	}
}

// TestArchive_NoCounter_NoOp verifies that Add on a nil receiver returns nil.
// Callers that pass nil opt out of accounting; the documented no-op preserves
// the additive default contract for library-API consumers.
func TestArchive_NoCounter_NoOp(t *testing.T) {
	t.Parallel()

	var c *file.ArchiveCounter
	if err := c.Add(1 << 20); err != nil {
		t.Fatalf("nil receiver Add returned %v; want nil", err)
	}
	// Multiple calls remain no-op.
	for range 4 {
		if err := c.Add(1 << 20); err != nil {
			t.Fatalf("nil receiver Add returned %v; want nil", err)
		}
	}
}

// TestArchiveCounter_BelowLimits_Succeeds is the positive case: a write under
// both caps returns nil and increments Total.
func TestArchiveCounter_BelowLimits_Succeeds(t *testing.T) {
	t.Parallel()

	c := &file.ArchiveCounter{MaxBytes: 1 << 20, MaxRatio: 100, InputBytes: 1 << 14}
	if err := c.Add(1024); err != nil {
		t.Fatalf("Add returned %v; want nil", err)
	}
	if got := c.Total.Load(); got != 1024 {
		t.Fatalf("Total = %d; want 1024", got)
	}
	if err := c.Add(2048); err != nil {
		t.Fatalf("Add returned %v; want nil", err)
	}
	if got := c.Total.Load(); got != 3072 {
		t.Fatalf("Total = %d; want 3072", got)
	}
}

// TestArchiveCounter_AtomicConcurrency runs N goroutines that each call Add
// and checks Total equals the sum of all writes (no torn reads, no lost
// updates). The race detector verifies the atomic semantics independently.
func TestArchiveCounter_AtomicConcurrency(t *testing.T) {
	t.Parallel()

	const goroutines = 64
	const perG = 1024
	const writeSize = 8

	c := &file.ArchiveCounter{
		MaxBytes:   int64(goroutines) * int64(perG) * int64(writeSize) * 2,
		InputBytes: 1 << 30,
	}

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			for range perG {
				if err := c.Add(writeSize); err != nil {
					t.Errorf("Add returned %v; want nil", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	want := int64(goroutines) * int64(perG) * int64(writeSize)
	if got := c.Total.Load(); got != want {
		t.Fatalf("Total = %d; want %d (lost updates indicate non-atomic Add)", got, want)
	}
}

// TestExtractZip_DefaultBytesCap_Fires proves the package-level default cap is
// applied at the ExtractZip allocation site. The production default
// (file.DefaultMaxArchiveBytes = 32 GiB) is too large to synthesize, so the
// test temporarily shrinks defaultMaxArchiveBytes; the lowest-blast-radius
// override available without touching production callers.
func TestExtractZip_DefaultBytesCap_Fires(t *testing.T) {
	const capBytes = 1024
	const payload = 4096

	original := defaultMaxArchiveBytes
	defaultMaxArchiveBytes = capBytes
	t.Cleanup(func() { defaultMaxArchiveBytes = original })

	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "oversize.zip")
	zf, err := file.OpenFileIn(tmp, "oversize.zip", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}

	zw := zip.NewWriter(zf)
	w, err := zw.Create("payload.bin")
	if err != nil {
		_ = zf.Close()
		t.Fatalf("create entry: %v", err)
	}
	if _, err := w.Write(make([]byte, payload)); err != nil {
		_ = zf.Close()
		t.Fatalf("write payload: %v", err)
	}
	if err := zw.Close(); err != nil {
		_ = zf.Close()
		t.Fatalf("close zip writer: %v", err)
	}
	if err := zf.Close(); err != nil {
		t.Fatalf("close zip file: %v", err)
	}

	dst := filepath.Join(tmp, "out")
	err = ExtractZip(t.Context(), dst, zipPath)
	if err == nil {
		t.Fatalf("ExtractZip succeeded; want ErrArchiveBytesCap")
	}
	if !errors.Is(err, file.ErrArchiveBytesCap) {
		t.Fatalf("ExtractZip err = %v; want chain containing ErrArchiveBytesCap", err)
	}
}

// TestExtractGzip_RatioCap_Fires proves the standalone gzip decompressor wires
// an ArchiveCounter so a high-expansion single stream is rejected by the ratio
// cap. A run of zeros compresses to a tiny payload, yielding an expansion ratio
// far above the low cap supplied through the context Config.
func TestExtractGzip_RatioCap_Fires(t *testing.T) {
	t.Parallel()

	const payload = 64 * 1024

	tmp := t.TempDir()
	root := openTestRoot(t, tmp)
	gzPath := filepath.Join(tmp, "bomb.gz")
	gf, err := root.OpenFile("bomb.gz", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create gz: %v", err)
	}
	gw := gzip.NewWriter(gf)
	if _, err := gw.Write(make([]byte, payload)); err != nil {
		_ = gf.Close()
		t.Fatalf("write payload: %v", err)
	}
	if err := gw.Close(); err != nil {
		_ = gf.Close()
		t.Fatalf("close gzip writer: %v", err)
	}
	if err := gf.Close(); err != nil {
		t.Fatalf("close gz file: %v", err)
	}

	cfg := &malcontent.Config{MaxArchiveRatio: 2, ArchiveRatioFloorBytes: -1}
	ctx := malcontent.ContextWithConfig(t.Context(), cfg)

	dst := filepath.Join(tmp, "out")
	if err := root.MkdirAll("out", 0o700); err != nil {
		t.Fatalf("mkdir dst: %v", err)
	}
	err = ExtractGzip(ctx, dst, gzPath)
	if err == nil {
		t.Fatalf("ExtractGzip succeeded; want ErrArchiveRatioCap")
	}
	if !errors.Is(err, file.ErrArchiveRatioCap) {
		t.Fatalf("ExtractGzip err = %v; want chain containing ErrArchiveRatioCap", err)
	}
}

// TestResolveArchiveCaps_DefaultsWhenNoConfig verifies that with no Config on
// the context, resolveArchiveCaps returns the package-level defaults.
func TestResolveArchiveCaps_DefaultsWhenNoConfig(t *testing.T) {
	t.Parallel()

	gotBytes, gotRatio := resolveArchiveCaps(t.Context())
	if gotBytes != defaultMaxArchiveBytes {
		t.Fatalf("maxBytes = %d; want %d", gotBytes, defaultMaxArchiveBytes)
	}
	if gotRatio != file.DefaultMaxArchiveRatio {
		t.Fatalf("maxRatio = %v; want %v", gotRatio, file.DefaultMaxArchiveRatio)
	}
}

// TestResolveArchiveCaps_ConfigOverrides covers the precedence rules: a
// non-zero Config field overrides the default; a zero/unset field falls back.
// A nil Config on the context is equivalent to no Config at all.
func TestResolveArchiveCaps_ConfigOverrides(t *testing.T) {
	t.Parallel()

	const customBytes int64 = 4096
	const customRatio float64 = 7.5

	tests := []struct {
		name      string
		cfg       *malcontent.Config
		wantBytes int64
		wantRatio float64
	}{
		{
			name:      "nil_config",
			cfg:       nil,
			wantBytes: defaultMaxArchiveBytes,
			wantRatio: file.DefaultMaxArchiveRatio,
		},
		{
			name:      "zero_values_config",
			cfg:       &malcontent.Config{},
			wantBytes: defaultMaxArchiveBytes,
			wantRatio: file.DefaultMaxArchiveRatio,
		},
		{
			name:      "bytes_override_only",
			cfg:       &malcontent.Config{MaxArchiveBytes: customBytes},
			wantBytes: customBytes,
			wantRatio: file.DefaultMaxArchiveRatio,
		},
		{
			name:      "ratio_override_only",
			cfg:       &malcontent.Config{MaxArchiveRatio: customRatio},
			wantBytes: defaultMaxArchiveBytes,
			wantRatio: customRatio,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := malcontent.ContextWithConfig(t.Context(), tc.cfg)
			gotBytes, gotRatio := resolveArchiveCaps(ctx)
			if gotBytes != tc.wantBytes {
				t.Fatalf("maxBytes = %d; want %d", gotBytes, tc.wantBytes)
			}
			if gotRatio != tc.wantRatio {
				t.Fatalf("maxRatio = %v; want %v", gotRatio, tc.wantRatio)
			}
		})
	}
}

// TestArchiveRatioFloor pins that the ratio cap leaves a small archive alone
// and still stops a large one. Zeros compress about a thousand times, far
// past the default ratio of 100: 1 MiB of them is under the default floor
// and is extracted; 32 MiB is over it and is not. With the floor turned off
// the small archive fails too.
func TestArchiveRatioFloor(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		payload int
		cfg     *malcontent.Config
		wantCap bool
	}{
		{name: "under the default floor", payload: 1 << 20},
		{name: "over the default floor", payload: 32 << 20, wantCap: true},
		{name: "floor turned off", payload: 1 << 20, cfg: &malcontent.Config{ArchiveRatioFloorBytes: -1}, wantCap: true},
		{name: "floor raised past the archive", payload: 32 << 20, cfg: &malcontent.Config{ArchiveRatioFloorBytes: 64 << 20}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var gz bytes.Buffer
			gw := gzip.NewWriter(&gz)
			if _, err := gw.Write(make([]byte, tc.payload)); err != nil {
				t.Fatal(err)
			}
			if err := gw.Close(); err != nil {
				t.Fatal(err)
			}
			src := writeTemp(t, "zeros.gz", gz.Bytes())
			ctx := t.Context()
			if tc.cfg != nil {
				ctx = malcontent.ContextWithConfig(ctx, tc.cfg)
			}
			err := ExtractGzip(ctx, t.TempDir(), src)
			if got := errors.Is(err, file.ErrArchiveRatioCap); got != tc.wantCap {
				t.Errorf("ErrArchiveRatioCap: got = %v (err %v), want = %v", got, err, tc.wantCap)
			}
		})
	}
}
