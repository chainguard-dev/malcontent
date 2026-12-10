// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/chainguard-dev/malcontent/pkg/file"
	"github.com/chainguard-dev/malcontent/pkg/malcontent"
)

const testPayload = "MALICIOUS_BYPASS_PAYLOAD_9f2c7a1e"

// rawTarHeader builds a 512-byte ustar header block directly so that tests can
// express structures the archive/tar writer refuses to emit.
func rawTarHeader(name string, size int, typeflag byte) []byte {
	return rawTarHeaderSizeField(name, fmt.Sprintf("%011o\x00", size), typeflag)
}

// rawTarHeaderSizeField is rawTarHeader with the 12-byte size field given
// verbatim, for encodings such as base-256.
func rawTarHeaderSizeField(name, sizeField string, typeflag byte) []byte {
	blk := make([]byte, tarBlockSize)
	copy(blk[0:100], name)
	copy(blk[100:108], "0000600\x00")
	copy(blk[108:116], "0000000\x00")
	copy(blk[116:124], "0000000\x00")
	copy(blk[124:136], sizeField)
	copy(blk[136:148], "00000000000\x00")
	blk[156] = typeflag
	copy(blk[257:263], "ustar\x00")
	copy(blk[263:265], "00")

	for i := 148; i < 156; i++ {
		blk[i] = ' '
	}
	sum := 0
	for _, b := range blk {
		sum += int(b)
	}
	copy(blk[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return blk
}

// rawPAXEntry builds a PAX extended header carrying records, followed by an
// entry whose own size field is sizeField and whose data is body, padded to a
// block boundary.
func rawPAXEntry(records map[string]string, sizeField int, body []byte) []byte {
	paxData := make([]byte, 0, tarBlockSize)
	for _, k := range slices.Sorted(maps.Keys(records)) {
		rec := " " + k + "=" + records[k] + "\n"
		n := len(rec) + 1
		for len(fmt.Sprint(n))+len(rec) != n {
			n++
		}
		paxData = append(paxData, fmt.Sprint(n)+rec...)
	}
	pad := func(b []byte) []byte {
		return slices.Concat(b, make([]byte, (tarBlockSize-len(b)%tarBlockSize)%tarBlockSize))
	}
	return slices.Concat(
		rawTarHeader("PaxHeaders/f.txt", len(paxData), tar.TypeXHeader), pad(paxData),
		rawTarHeader("f.txt", sizeField, tar.TypeReg), pad(body),
	)
}

// tarWithEntry returns a well-formed single-entry tar including its
// end-of-archive marker.
func tarWithEntry(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func validTar(t *testing.T) []byte {
	t.Helper()
	return tarWithEntry(t, "benign.txt", "benign")
}

func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	gw := gzip.NewWriter(&out)
	if _, err := gw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := file.WriteFileIn(dir, name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

// corpusContains reports whether any extracted file holds the payload marker.
func corpusContains(t *testing.T, root, marker string) bool {
	t.Helper()
	r := openTestRoot(t, root)
	found := false
	if err := fs.WalkDir(r.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil //nolint:nilerr // unreadable entries simply cannot hold the marker
		}
		data, readErr := r.ReadFile(p)
		if readErr == nil && bytes.Contains(data, []byte(marker)) {
			found = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return found
}

// TestExtractTarUnaccountedBytes covers archive bytes that the tar reader does
// not surface as entry content. Each must be reported so the caller retains the
// archive for scanning instead of deleting it as fully processed.
func TestExtractTarUnaccountedBytes(t *testing.T) {
	payload := []byte("#!/bin/sh\n# " + testPayload + "\n")
	valid := validTar(t)

	// stuffed hides the payload in the padding between an entry's declared end
	// and its next block boundary, which archive/tar skips without reporting.
	stuffedBody := make([]byte, tarBlockSize)
	stuffedBody[0] = 'x'
	copy(stuffedBody[1:], payload)
	stuffed := slices.Concat(rawTarHeader("small.txt", 1, tar.TypeReg), stuffedBody, make([]byte, 2*tarBlockSize))

	longName := tarWithEntry(t, strings.Repeat("a", 300)+".txt", "benign")

	// A global PAX header is returned by tr.Next before its padding is read.
	var globalBuf bytes.Buffer
	gw := tar.NewWriter(&globalBuf)
	if err := gw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "global"}}); err != nil {
		t.Fatal(err)
	}
	if err := gw.Flush(); err != nil {
		t.Fatal(err)
	}
	global := globalBuf.Bytes()

	// A global PAX header whose own block padding holds the payload.
	globalRec := "22 comment=global-hdr\n"
	globalData := make([]byte, tarBlockSize)
	copy(globalData, globalRec)
	copy(globalData[len(globalRec)+8:], payload)
	globalPadded := slices.Concat(rawTarHeader("pax_global_header", len(globalRec), tar.TypeXGlobalHeader), globalData)

	// PAX sparse entries: the header's Size is the logical size, and the walk
	// does not model the stored layout. Format 0.1 carries a GNU.sparse.map
	// record; format 1.0 has none and stores its map at the start of the data.
	paxSparse := slices.Concat(
		rawPAXEntry(map[string]string{
			"GNU.sparse.size":      "6",
			"GNU.sparse.numblocks": "1",
			"GNU.sparse.map":       "0,6",
		}, 6, []byte("benign")),
		make([]byte, 2*tarBlockSize),
	)
	sparseMap := make([]byte, tarBlockSize)
	copy(sparseMap, "1\n0\n6\n")
	paxSparse10Body := slices.Concat(sparseMap, []byte("benign"))
	paxSparse10 := slices.Concat(
		rawPAXEntry(map[string]string{
			"GNU.sparse.major":    "1",
			"GNU.sparse.minor":    "0",
			"GNU.sparse.name":     "f.txt",
			"GNU.sparse.realsize": "6",
		}, len(paxSparse10Body), paxSparse10Body),
		make([]byte, 2*tarBlockSize),
	)

	// Header forms whose raw size field and typeflag give a different data
	// count from the header archive/tar returns. Each is placed before an
	// ordinary archive, before an entry with a payload in its padding, and as
	// the last entry before the end-of-archive marker.
	headerForms := []struct {
		name string
		form []byte
		// reportedAlone is set for a form the auditor reports even when
		// nothing is hidden after it.
		reportedAlone bool
	}{
		{
			// archive/tar ignores the size of a header-only entry, even a
			// negative base-256 one, but no common tar writer produces one.
			name:          "negative base-256 size on a directory",
			form:          rawTarHeaderSizeField("d/", strings.Repeat("\xff", 12), tar.TypeDir),
			reportedAlone: true,
		},
		{
			name: "PAX size record smaller than the size field",
			form: rawPAXEntry(map[string]string{"size": "6"}, 0o77777777777, []byte("benign")),
		},
		{
			name: "PAX size record larger than the size field",
			form: rawPAXEntry(map[string]string{"size": "1024"}, 0, bytes.Repeat([]byte("A"), 1024)),
		},
		{
			// archive/tar reads typeflag NUL with a trailing slash as a
			// directory, which carries no data whatever its size field says.
			name: "typeflag NUL directory with a size field",
			form: rawTarHeader("d/", 0o77777777777, tar.TypeRegA), //nolint:staticcheck // the deprecated typeflag is the point
		},
	}

	type unaccountedCase struct {
		name       string
		filename   string
		data       []byte
		wantUnacct bool
	}
	tests := make([]unaccountedCase, 0, 12+4*len(headerForms))
	tests = append(tests, []unaccountedCase{
		{
			name:       "trailing data after end-of-archive marker",
			filename:   "trailing.tar",
			data:       slices.Concat(valid, payload),
			wantUnacct: true,
		},
		{
			name:       "trailing zero padding to blocking factor is legitimate",
			filename:   "padded.tar",
			data:       slices.Concat(valid, make([]byte, 10240)),
			wantUnacct: false,
		},
		{
			name:       "payload stuffed into entry block padding",
			filename:   "stuffed.tar",
			data:       stuffed,
			wantUnacct: true,
		},
		{
			name:       "well-formed archive reports nothing",
			filename:   "clean.tar",
			data:       valid,
			wantUnacct: false,
		},
		{
			name:       "long entry names use extension headers cleanly",
			filename:   "longname.tar",
			data:       longName,
			wantUnacct: false,
		},
		{
			name:       "global PAX header reports nothing",
			filename:   "global.tar",
			data:       slices.Concat(global, valid),
			wantUnacct: false,
		},
		{
			name:       "global PAX header then trailing data",
			filename:   "global-trailing.tar",
			data:       slices.Concat(global, valid, payload),
			wantUnacct: true,
		},
		{
			name:       "payload in global PAX header padding",
			filename:   "global-padded.tar",
			data:       slices.Concat(globalPadded, valid),
			wantUnacct: true,
		},
		{
			name:       "PAX sparse 0.1 entry is reported",
			filename:   "paxsparse.tar",
			data:       paxSparse,
			wantUnacct: true,
		},
		{
			name:       "PAX sparse 1.0 entry is reported",
			filename:   "paxsparse10.tar",
			data:       paxSparse10,
			wantUnacct: true,
		},
		{
			name:       "trailing data after gzip stream",
			filename:   "trailing.tar.gz",
			data:       slices.Concat(gzipBytes(t, valid), payload),
			wantUnacct: true,
		},
		{
			name:       "well-formed gzip archive reports nothing",
			filename:   "clean.tar.gz",
			data:       gzipBytes(t, valid),
			wantUnacct: false,
		},
	}...)

	for _, hf := range headerForms {
		alone := hf.name + " alone reports nothing"
		if hf.reportedAlone {
			alone = hf.name + " alone is reported"
		}
		tests = append(tests,
			unaccountedCase{
				name:       hf.name + " then trailing data",
				filename:   "form-trailing.tar",
				data:       slices.Concat(hf.form, valid, payload),
				wantUnacct: true,
			},
			unaccountedCase{
				name:       hf.name + " then payload in the next entry's padding",
				filename:   "form-stuffed.tar",
				data:       slices.Concat(hf.form, stuffed),
				wantUnacct: true,
			},
			unaccountedCase{
				name:       hf.name + " as the last entry then trailing data",
				filename:   "form-last.tar",
				data:       slices.Concat(hf.form, make([]byte, 2*tarBlockSize), payload),
				wantUnacct: true,
			},
			unaccountedCase{
				name:       alone,
				filename:   "form-clean.tar",
				data:       slices.Concat(hf.form, valid),
				wantUnacct: hf.reportedAlone,
			},
		)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := writeTemp(t, tt.filename, tt.data)
			dst := t.TempDir()
			err := ExtractTar(t.Context(), dst, src)
			if tt.wantUnacct {
				if !errors.Is(err, ErrUnaccountedBytes) {
					t.Errorf("err = %v, want ErrUnaccountedBytes", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if !corpusContains(t, dst, "benign") {
				t.Error("benign content was not extracted")
			}
		})
	}
}

// TestExtractTarDataBearingTypeflag ensures entries whose typeflag is not
// tar.TypeReg but which still carry data reach the extraction directory.
func TestExtractTarDataBearingTypeflag(t *testing.T) {
	payload := []byte("#!/bin/sh\n# " + testPayload + "\n")

	tests := []struct {
		name     string
		typeflag byte
	}{
		{name: "contiguous file", typeflag: tar.TypeCont},
		{name: "unrecognized typeflag", typeflag: 'Z'},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := make([]byte, tarBlockSize)
			copy(body, payload)
			raw := append(rawTarHeader("evil.sh", len(payload), tt.typeflag), body...)
			raw = append(raw, make([]byte, 2*tarBlockSize)...)

			src := writeTemp(t, "typeflag.tar", raw)
			out := t.TempDir()
			if err := ExtractTar(t.Context(), out, src); err != nil {
				t.Fatalf("ExtractTar: %v", err)
			}
			if !corpusContains(t, out, testPayload) {
				t.Error("payload absent from extraction dir; entry content was discarded")
			}
		})
	}
}

// TestExtractTarRealArchives guards against auditor false positives on archives
// produced by real-world tooling.
func TestExtractTarRealArchives(t *testing.T) {
	for _, src := range []string{
		"../action/testdata/apko.tar.gz",
		"../action/testdata/apko_nested.tar.gz",
		"../action/testdata/static.tar.xz",
		"testdata/symlink_valid.tar",
	} {
		t.Run(filepath.Base(src), func(t *testing.T) {
			if _, err := file.Stat(src); err != nil {
				t.Skipf("fixture unavailable: %v", err)
			}
			if err := ExtractTar(t.Context(), t.TempDir(), src); err != nil {
				t.Errorf("ExtractTar(%s) = %v, want nil", src, err)
			}
		})
	}
}

// TestExtractZipUnaccountedBytes covers zip bytes outside the region described
// by the central directory.
func TestExtractZipUnaccountedBytes(t *testing.T) {
	payload := []byte("#!/bin/sh\n# " + testPayload + "\n")

	valid := zipWithEntry(t, "")
	commented := zipWithEntry(t, "a legitimate archive comment")

	tests := []struct {
		name       string
		data       []byte
		wantUnacct bool
	}{
		{
			name:       "data appended after end of central directory",
			data:       slices.Concat(valid, payload),
			wantUnacct: true,
		},
		{
			name:       "well-formed archive reports nothing",
			data:       valid,
			wantUnacct: false,
		},
		{
			name:       "archive comment is legitimate trailing content",
			data:       commented,
			wantUnacct: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := writeTemp(t, "archive.zip", tt.data)
			err := ExtractZip(t.Context(), t.TempDir(), src)
			if got := errors.Is(err, ErrUnaccountedBytes); got != tt.wantUnacct {
				t.Errorf("ErrUnaccountedBytes = %v (err %v), want %v", got, err, tt.wantUnacct)
			}
		})
	}
}

// zipWithEntry returns a well-formed single-entry zip, optionally carrying an
// archive comment.
func zipWithEntry(t *testing.T, comment string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("benign.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("benign")); err != nil {
		t.Fatal(err)
	}
	if comment != "" {
		if err := zw.SetComment(comment); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestNestedArchiveWithTrailingDataRetained is the end-to-end case from
// GHSA-fhhv-5r7x-fgjw: a nested tar carrying a payload after its end-of-archive
// marker must stay in the scan corpus rather than be deleted as fully extracted.
func TestNestedArchiveWithTrailingDataRetained(t *testing.T) {
	payload := []byte("#!/bin/sh\n# " + testPayload + "\necho hidden\n")
	evilTar := append(validTar(t), payload...)

	var outer bytes.Buffer
	gw := gzip.NewWriter(&outer)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{Name: "evil.tar", Mode: 0o600, Size: int64(len(evilTar))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(evilTar); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}

	src := writeTemp(t, "outer.tar.gz", outer.Bytes())
	root, err := ExtractArchiveToTempDir(t.Context(), malcontent.Config{}, src)
	if err != nil {
		t.Fatalf("ExtractArchiveToTempDir: %v", err)
	}
	defer file.RemoveAllIn(filepath.Dir(root), filepath.Base(root))

	if !corpusContains(t, root, testPayload) {
		t.Error("hidden payload escaped the scan corpus")
	}
}

// TestTopLevelArchiveRetainedOnFailure covers the top-level path: an archive
// that cannot be fully extracted must still reach the scan corpus, and must not
// fail the scan outright unless ExitExtraction is set.
func TestTopLevelArchiveRetainedOnFailure(t *testing.T) {
	payload := []byte("#!/bin/sh\n# " + testPayload + "\n")

	valid := validTar(t)
	truncated := gzipBytes(t, valid)
	truncated = slices.Concat(truncated[:len(truncated)/2], payload)

	tests := []struct {
		name     string
		filename string
		data     []byte
	}{
		{
			name:     "trailing data after end-of-archive marker",
			filename: "trailing.tar",
			data:     slices.Concat(valid, payload),
		},
		{
			name:     "truncated archive",
			filename: "truncated.tar.gz",
			data:     truncated,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := writeTemp(t, tt.filename, tt.data)

			root, err := ExtractArchiveToTempDir(t.Context(), malcontent.Config{}, src)
			if err != nil {
				t.Fatalf("ExtractArchiveToTempDir: %v", err)
			}
			defer file.RemoveAllIn(filepath.Dir(root), filepath.Base(root))

			if !corpusContains(t, root, testPayload) {
				t.Error("payload escaped the scan corpus")
			}

			// ExitExtraction opts into hard failure instead of retention.
			strict, err := ExtractArchiveToTempDir(t.Context(), malcontent.Config{ExitExtraction: true}, src)
			if err == nil {
				_ = file.RemoveAllIn(filepath.Dir(strict), filepath.Base(strict))
				t.Error("ExtractArchiveToTempDir with ExitExtraction = nil error, want failure")
			}
		})
	}
}
