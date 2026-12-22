// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"bytes"
	"errors"
	"maps"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/chainguard-dev/malcontent/pkg/file"
	"github.com/chainguard-dev/malcontent/pkg/malcontent"
	"github.com/chainguard-dev/malcontent/pkg/render"
	"github.com/chainguard-dev/malcontent/pkg/report"
)

func TestArchiveEntryKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		archive string
		entry   string
		trim    []string
		want    string
	}{
		{name: "entry is keyed by its archive and its path inside it", archive: "/scan/a.zip", entry: "/app/main.sh", want: "/scan/a.zip ∴ /app/main.sh"},
		{name: "nested archive entry keeps the nested archive directory", archive: "/scan/outer.tar.gz", entry: "/lib/inner/app/main.sh", want: "/scan/outer.tar.gz ∴ /lib/inner/app/main.sh"},
		{name: "archive at the scan root is trimmed to its name", archive: "/scan/a.zip", entry: "/app/main.sh", trim: []string{"/scan"}, want: "a.zip ∴ /app/main.sh"},
		{name: "archive path is trimmed once", archive: "a/a/x.zip", entry: "/main.sh", trim: []string{"a"}, want: "a/x.zip ∴ /main.sh"},
		{name: "unmatched trim prefix leaves the archive path", archive: "/scan/a.zip", entry: "/main.sh", trim: []string{"/other"}, want: "/scan/a.zip ∴ /main.sh"},
		{name: "macOS private prefix is dropped as in display paths", archive: "/private/var/a.zip", entry: "/main.sh", want: "/var/a.zip ∴ /main.sh"},
		{name: "backslashes in the entry path become slashes only where they separate", archive: "a.zip", entry: `\app\main.sh`, want: pathTestSlashed("a.zip ∴ /app/main.sh", `a.zip ∴ \app\main.sh`)},
		{name: "an entry named with a backslash keeps it", archive: "a.zip", entry: `/app/a\b`, want: pathTestSlashed("a.zip ∴ /app/a/b", `a.zip ∴ /app/a\b`)},
		{name: "literal archive separator in archive path is escaped", archive: "/scan/dir ∴ /a.zip", entry: "/payload.sh", want: "/scan/dir %E2%88%B4 /a.zip ∴ /payload.sh"},
		{name: "literal archive separator in entry path is escaped", archive: "/scan/a.zip", entry: "/dir ∴ /payload.sh", want: "/scan/a.zip ∴ /dir %E2%88%B4 /payload.sh"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := archiveEntryKey(tt.archive, tt.entry, tt.trim); got != tt.want {
				t.Errorf("archiveEntryKey(%q, %q, %q): got = %q, want = %q", tt.archive, tt.entry, tt.trim, got, tt.want)
			}
		})
	}

	t.Run("archive inside an OCI image is named by the image and escapes literal separators", func(t *testing.T) {
		t.Parallel()
		ociTests := []struct {
			name    string
			archive string
			entry   string
			want    string
		}{
			{name: "normal OCI archive", archive: "/usr/lib/a.jar", entry: "/A.class", want: scanTestImageURI + " ∴ /usr/lib/a.jar ∴ /A.class"},
			{name: "OCI archive with literal separator in path", archive: "/usr/lib ∴ /a.jar", entry: "/A.class", want: scanTestImageURI + " ∴ /usr/lib %E2%88%B4 /a.jar ∴ /A.class"},
			{name: "OCI archive with literal separator in entry", archive: "/usr/lib/a.jar", entry: "/a ∴ /A.class", want: scanTestImageURI + " ∴ /usr/lib/a.jar ∴ /a %E2%88%B4 /A.class"},
		}
		for _, tt := range ociTests {
			if got := ociArchiveEntryKey(scanTestImageURI, tt.archive, tt.entry, nil); got != tt.want {
				t.Errorf("%s: ociArchiveEntryKey = %q, want %q", tt.name, got, tt.want)
			}
		}
	})

	t.Run("same entry in different archives has different keys", func(t *testing.T) {
		t.Parallel()
		archives := []string{"/scan/a.zip", "/scan/b.zip", "/scan/sub/a.zip", "/other/a.zip"}
		seen := map[string]string{}
		for _, a := range archives {
			key := archiveEntryKey(a, "/app/main.sh", nil)
			if prev, ok := seen[key]; ok {
				t.Errorf("key %q: got it for both %q and %q, want distinct keys", key, prev, a)
			}
			seen[key] = a
		}
	})
}

func TestFileKey(t *testing.T) {
	t.Parallel()
	const extract = "/tmp/oci-extract"
	oci := scanPathInfo{originalPath: scanTestImageURI, effectivePath: extract, ociExtractPath: extract, imageURI: scanTestImageURI}

	tests := []struct {
		name     string
		path     string
		scanInfo scanPathInfo
		ociScan  bool
		trim     []string
		want     string
	}{
		{name: "file is keyed by its path", path: "/scan/app/main.sh", scanInfo: scanPathInfo{originalPath: "/scan", effectivePath: "/scan"}, want: "/scan/app/main.sh"},
		{name: "file path is trimmed", path: "/scan/app/main.sh", scanInfo: scanPathInfo{originalPath: "/scan", effectivePath: "/scan"}, trim: []string{"/scan"}, want: "app/main.sh"},
		{name: "file path with literal archive separator is escaped", path: "/scan/a.zip ∴ /payload.sh", scanInfo: scanPathInfo{originalPath: "/scan", effectivePath: "/scan"}, want: "/scan/a.zip %E2%88%B4 /payload.sh"},
		{name: "OCI image file is keyed by the image and its path in it", path: extract + "/app/main.sh", scanInfo: oci, ociScan: true, want: scanTestImageURI + " ∴ /app/main.sh"},
		{name: "OCI image file with literal archive separator is escaped", path: extract + "/a.zip ∴ /payload.sh", scanInfo: oci, ociScan: true, want: scanTestImageURI + " ∴ /a.zip %E2%88%B4 /payload.sh"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := malcontent.Config{OCI: tt.ociScan, TrimPrefixes: tt.trim}
			if got := fileKey(tt.path, tt.scanInfo, c); got != tt.want {
				t.Errorf("fileKey(%q): got = %q, want = %q", tt.path, got, tt.want)
			}
		})
	}
}

// scanTestEntries maps entry names to the hit and clean fixture contents.
func scanTestEntries(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{
		"app/locale.sh":    []byte(scanTestLocaleScript),
		"app/package.json": readTestFile(t, scanTestNPMFixture),
	}
}

func TestScanArchiveEntryKeysAreDistinct(t *testing.T) {
	t.Parallel()
	yrs, rfs := scanTestRules(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve scan root: %v", err)
	}

	buildZipFile(t, filepath.Join(root, "a.zip"), scanTestEntries(t))
	buildZipFile(t, filepath.Join(root, "b.zip"), scanTestEntries(t))
	if err := file.MkdirAllIn(root, "sub", 0o700); err != nil {
		t.Fatalf("create sub: %v", err)
	}
	buildZipFile(t, filepath.Join(root, "sub", "a.zip"), scanTestEntries(t))
	inner := filepath.Join(t.TempDir(), "inner.zip")
	buildZipFile(t, inner, scanTestEntries(t))
	outer := map[string][]byte{
		"app/package.json": readTestFile(t, scanTestNPMFixture),
		"lib/inner.zip":    readTestFile(t, inner),
	}
	buildZipFile(t, filepath.Join(root, "outer.zip"), outer)

	tests := []struct {
		name      string
		scanPaths []string
		trim      []string
		want      []string
	}{
		{
			name:      "archives in a directory keep their entries apart",
			scanPaths: []string{root},
			trim:      []string{root},
			want: []string{
				"a.zip ∴ /app/locale.sh", "a.zip ∴ /app/package.json",
				"b.zip ∴ /app/locale.sh", "b.zip ∴ /app/package.json",
				"outer.zip ∴ /app/package.json", "outer.zip ∴ /lib/inner/app/locale.sh", "outer.zip ∴ /lib/inner/app/package.json",
				"sub/a.zip ∴ /app/locale.sh", "sub/a.zip ∴ /app/package.json",
			},
		},
		{
			name:      "archive given as the scan path is keyed by that path",
			scanPaths: []string{filepath.Join(root, "a.zip")},
			want:      []string{report.DisplayPath(filepath.Join(root, "a.zip"), nil) + " ∴ /app/locale.sh", report.DisplayPath(filepath.Join(root, "a.zip"), nil) + " ∴ /app/package.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := malcontent.Config{Concurrency: 2, Rules: yrs, RuleFS: rfs, ScanPaths: tt.scanPaths, TrimPrefixes: tt.trim}

			r, err := Scan(t.Context(), c)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := scanTestKeys(r.Files); !slices.Equal(got, tt.want) {
				t.Errorf("report keys: got = %v, want = %v", got, tt.want)
			}
			r.Files.Range(func(key string, fr *malcontent.FileReport) bool {
				if fr.Path != key {
					t.Errorf("Path for key %q: got = %q, want = %q", key, fr.Path, key)
				}
				return true
			})
		})
	}
}

func TestScanArchiveEntryPathsWithSymlinkedTempDir(t *testing.T) {
	// Not parallel: points TMPDIR at a symlink.
	yrs, rfs := scanTestRules(t)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	archivePath := filepath.Join(base, "bundle.zip")
	buildZipFile(t, archivePath, scanTestEntries(t))
	baseRoot := scanTestOpenRoot(t, base)
	realTmp := filepath.Join(base, "tmp-real")
	if err := baseRoot.Mkdir("tmp-real", 0o700); err != nil {
		t.Fatalf("create %s: %v", realTmp, err)
	}
	linkTmp := filepath.Join(base, "tmp-link")
	if err := baseRoot.Symlink(realTmp, "tmp-link"); err != nil {
		t.Fatalf("symlink %s: %v", linkTmp, err)
	}
	t.Setenv("TMPDIR", linkTmp)

	c := malcontent.Config{Concurrency: 2, Rules: yrs, RuleFS: rfs, ScanPaths: []string{archivePath}}
	r, err := Scan(t.Context(), c)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	displayed := report.DisplayPath(archivePath, nil)
	want := []string{displayed + " ∴ /app/locale.sh", displayed + " ∴ /app/package.json"}
	if got := scanTestKeys(r.Files); !slices.Equal(got, want) {
		t.Errorf("report keys: got = %v, want = %v", got, want)
	}
	r.Files.Range(func(key string, fr *malcontent.FileReport) bool {
		if fr.Path != key {
			t.Errorf("Path for key %q: got = %q, want = %q", key, fr.Path, key)
		}
		if strings.Contains(fr.Path, realTmp) || strings.Contains(fr.Path, linkTmp) {
			t.Errorf("Path: got = %q, want no temporary directory", fr.Path)
		}
		return true
	})

	left, err := scanTestReadDir(realTmp)
	if err != nil {
		t.Fatalf("read %s: %v", realTmp, err)
	}
	if len(left) != 0 {
		t.Errorf("temporary entries after scan: got = %d, want = 0", len(left))
	}
}

func TestProcessPathsEvaluatesEachOCIImageOnItsOwn(t *testing.T) {
	t.Parallel()
	yrs, rfs := scanTestRules(t)
	fx := newScanTestFixture(t, yrs, rfs)
	cleanRoot := t.TempDir()
	clean := scanTestWriteFile(t, filepath.Join(cleanRoot, "app", "locale.sh"), []byte(scanTestLocaleScript))
	const firstImage = "registry.example/malcontent/first:latest"
	const secondImage = "registry.example/malcontent/second:latest"

	logger, _ := scanTestLogger()
	r := initializeReport(nil)
	matchChan := make(chan matchResult, 1)
	var once sync.Once
	c := malcontent.Config{Concurrency: 2, ExitFirstMiss: true, OCI: true, Rules: yrs, RuleFS: rfs}

	first := scanPathInfo{originalPath: firstImage, effectivePath: fx.root, ociExtractPath: fx.root, imageURI: firstImage}
	if err := processTestPaths(t, []string{fx.hit, fx.clean}, first, c, r, matchChan, &once, logger); err != nil {
		t.Fatalf("image with a hit under exit-first-miss: got = %v, want = nil", err)
	}
	if got, want := scanTestKeys(r.Files), []string{firstImage + " ∴ /app/locale.sh", firstImage + " ∴ /app/package.json"}; !slices.Equal(got, want) {
		t.Fatalf("keys after the first image: got = %v, want = %v", got, want)
	}

	second := scanPathInfo{originalPath: secondImage, effectivePath: cleanRoot, ociExtractPath: cleanRoot, imageURI: secondImage}
	err := processTestPaths(t, []string{clean}, second, c, r, matchChan, &once, logger)
	if !errors.Is(err, ErrMatchedCondition) {
		t.Fatalf("image without hits after one with hits: got = %v, want = %v", err, ErrMatchedCondition)
	}
	if !strings.Contains(err.Error(), secondImage) {
		t.Errorf("error: got = %v, want it to name %q", err, secondImage)
	}
	if got := r.Files.Size(); got != 0 {
		t.Errorf("reports after a miss: got = %d, want = 0", got)
	}
}

// TestScanKeepsBackslashNamesDistinct checks that a file whose name holds a
// backslash, which only Windows takes for a separator, keeps a key of its
// own beside the file at the path the backslash would stand for.
func TestScanKeepsBackslashNamesDistinct(t *testing.T) {
	t.Parallel()
	if filepath.Separator == '\\' {
		t.Skip("a backslash separates names here")
	}
	yrs, rfs := scanTestRules(t)
	dir := diffTestTempDir(t)
	tests := []struct {
		name  string
		files []string
	}{
		{name: `"a\b" and "a/b" keep two keys`, files: []string{`a\b.sh`, "a/b.sh"}},
		{name: `a name with a backslash alone keeps it`, files: []string{`c\d.sh`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := filepath.Join(dir, strings.NewReplacer(`\`, "_", "/", "_", `"`, "", " ", "_").Replace(tt.name))
			want := make([]string, 0, len(tt.files))
			for _, name := range tt.files {
				want = append(want, scanTestWriteFile(t, filepath.Join(root, name), []byte(diffTestShellPayload(name))))
			}
			c := malcontent.Config{Concurrency: 1, Rules: yrs, RuleFS: rfs, ScanPaths: []string{root}}
			r, err := Scan(t.Context(), c)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := scanTestKeys(r.Files); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
				t.Errorf("report keys: got = %q, want = %q", got, want)
			}
		})
	}
}

// TestScanKeepsArchiveSeparatorNamesDistinct verifies that a regular file whose
// path contains a literal " ∴ " does not collide with an archive member key (or
// with a file whose path literally contains the escaped marker) in Scan, JSON,
// YAML, or Diff reports.
func TestScanKeepsArchiveSeparatorNamesDistinct(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows strips trailing spaces from directory names")
	}
	yrs, rfs := scanTestRules(t)

	t.Run("colliding regular file, archive member, and escaped-marker file stay distinct in JSON and YAML", func(t *testing.T) {
		t.Parallel()
		root := diffTestTempDir(t)

		archivePayload := []byte(diffTestShellPayload("archive-member"))
		literalPayload := []byte(diffTestShellPayload("literal-separator"))
		escapedPayload := []byte(diffTestShellPayload("escaped-marker"))

		buildZipFile(t, filepath.Join(root, "a.zip"), map[string][]byte{"payload.sh": archivePayload})
		scanTestWriteFile(t, filepath.Join(root, "a.zip ∴ ", "payload.sh"), literalPayload)
		scanTestWriteFile(t, filepath.Join(root, "a.zip %E2%88%B4 ", "payload.sh"), escapedPayload)

		c := malcontent.Config{Concurrency: 2, Rules: yrs, RuleFS: rfs, ScanPaths: []string{root}}
		r, err := Scan(t.Context(), c)
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}

		archiveKey := filepath.Join(root, "a.zip") + " ∴ /payload.sh"
		literalKey := filepath.Join(root, "a.zip %E2%88%B4 ", "payload.sh")
		escapedKey := filepath.Join(root, "a.zip %%E2%88%B4 ", "payload.sh")
		wantKeys := slices.Sorted(slices.Values([]string{archiveKey, literalKey, escapedKey}))

		if got := scanTestKeys(r.Files); !slices.Equal(got, wantKeys) {
			t.Fatalf("report keys: got = %q, want = %q", got, wantKeys)
		}

		shas := map[string]string{}
		r.Files.Range(func(key string, fr *malcontent.FileReport) bool {
			if fr.Path != key {
				t.Errorf("Path for key %q: got = %q, want = %q", key, fr.Path, key)
			}
			shas[key] = fr.SHA256
			return true
		})
		if shas[archiveKey] == shas[literalKey] || shas[archiveKey] == shas[escapedKey] || shas[literalKey] == shas[escapedKey] {
			t.Fatalf("distinct files must retain distinct SHA256 digests: %+v", shas)
		}

		for _, format := range []string{"json", "yaml"} {
			var buf bytes.Buffer
			rend, err := render.New(format, &buf)
			if err != nil {
				t.Fatalf("render.New(%q): %v", format, err)
			}
			if err := rend.Full(t.Context(), &c, r); err != nil {
				t.Fatalf("%s render: %v", format, err)
			}
			loaded, err := report.Load(buf.Bytes())
			if err != nil {
				t.Fatalf("report.Load(%s): %v", format, err)
			}
			if got := slices.Sorted(maps.Keys(loaded.FileReports)); !slices.Equal(got, wantKeys) {
				t.Errorf("%s keys: got = %q, want = %q", format, got, wantKeys)
			}
			for _, k := range wantKeys {
				if fr := loaded.FileReports[k]; fr == nil || fr.SHA256 != shas[k] {
					t.Errorf("%s entry %q: got = %+v, want SHA256 %q", format, k, fr, shas[k])
				}
			}
		}
	})

	t.Run("harmless decoy at colliding path cannot hide archive member finding", func(t *testing.T) {
		t.Parallel()
		root := diffTestTempDir(t)

		buildZipFile(t, filepath.Join(root, "a.zip"), map[string][]byte{"payload.sh": []byte(diffTestShellPayload("hidden-archive"))})
		scanTestWriteFile(t, filepath.Join(root, "a.zip ∴ ", "payload.sh"), []byte(scanTestLocaleScript))

		c := malcontent.Config{
			Concurrency: 2,
			MinFileRisk: report.HIGH,
			MinRisk:     report.HIGH,
			Rules:       yrs,
			RuleFS:      rfs,
			Scan:        true,
			ScanPaths:   []string{root},
		}
		r, err := Scan(t.Context(), c)
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		want := []string{filepath.Join(root, "a.zip") + " ∴ /payload.sh"}
		if got := scanTestKeys(r.Files); !slices.Equal(got, want) {
			t.Errorf("report keys: got = %q, want = %q", got, want)
		}
	})

	t.Run("diff keeps colliding archive member and regular file distinct", func(t *testing.T) {
		t.Parallel()
		root := diffTestTempDir(t)
		srcDir, destDir := filepath.Join(root, "src"), filepath.Join(root, "dest")
		scanTestWriteFile(t, filepath.Join(srcDir, "a.zip ∴ ", "payload.sh"), []byte(scanTestLocaleScript))
		buildZipFile(t, filepath.Join(srcDir, "a.zip"), map[string][]byte{"payload.sh": []byte(scanTestLocaleScript)})
		scanTestWriteFile(t, filepath.Join(destDir, "a.zip ∴ ", "payload.sh"), []byte(diffTestShellPayload("file-v2")))
		buildZipFile(t, filepath.Join(destDir, "a.zip"), map[string][]byte{"payload.sh": []byte(diffTestShellPayload("archive-v2"))})

		c := malcontent.Config{Concurrency: 2, Rules: yrs, RuleFS: rfs, ScanPaths: []string{srcDir, destDir}}
		r, err := Diff(t.Context(), c, nil)
		if err != nil {
			t.Fatalf("Diff: %v", err)
		}
		if got := r.Diff.Modified.Len(); got != 2 {
			t.Errorf("modified files: got = %d, want = 2", got)
		}
	})
}
