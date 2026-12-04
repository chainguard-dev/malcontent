// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"bytes"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/chainguard-dev/malcontent/pkg/malcontent"
	"github.com/chainguard-dev/malcontent/pkg/render"
	"github.com/chainguard-dev/malcontent/pkg/report"
)

// TestDiffReportsApplyBehaviorFilters checks that a diff of two reports
// applies the minimum risk and the rule categories to the behaviors the
// reports hold, rescoring the files they trim, so a file the category filter
// empties falls below the minimum file risk.
func TestDiffReportsApplyBehaviorFilters(t *testing.T) {
	t.Parallel()
	b := func(id string, risk int) *malcontent.Behavior { return &malcontent.Behavior{ID: id, RiskScore: risk} }
	root := diffTestTempDir(t)
	src, dest := filepath.Join(root, "src.json"), filepath.Join(root, "dest.json")
	diffTestWriteReport(t, src, map[string]*malcontent.FileReport{
		"/app/changed": {Path: "/app/changed", RiskScore: report.HIGH, Behaviors: []*malcontent.Behavior{
			b("exec/shell/command", report.HIGH), b("net/http/get", report.LOW),
		}},
		"/app/gone": {Path: "/app/gone", RiskScore: report.MEDIUM, Behaviors: []*malcontent.Behavior{b("fs/file/delete", report.MEDIUM)}},
	})
	diffTestWriteReport(t, dest, map[string]*malcontent.FileReport{
		"/app/changed": {Path: "/app/changed", RiskScore: report.HIGH, Behaviors: []*malcontent.Behavior{
			b("exec/shell/command", report.HIGH), b("fs/path/tmp", report.MEDIUM), b("net/http/get", report.LOW),
			b("net/socket/connect", report.MEDIUM), b("net/url/embedded", report.LOW),
		}},
		"/app/new": {Path: "/app/new", RiskScore: report.HIGH, Behaviors: []*malcontent.Behavior{b("net/http/post", report.HIGH)}},
	})

	tests := []struct {
		name             string
		minRisk          int
		categories       []string
		wantRemoved      []string
		wantAdded        []string
		wantIDs          []string // the behaviors /app/changed gains
		wantPreviousRisk int
		wantRisk         int
	}{
		{
			name:             "without filters every behavior is diffed",
			wantRemoved:      []string{"/app/gone"},
			wantAdded:        []string{"/app/new"},
			wantIDs:          []string{"fs/path/tmp", "net/socket/connect", "net/url/embedded"},
			wantPreviousRisk: report.HIGH,
			wantRisk:         report.HIGH,
		},
		{
			name:             "the minimum risk drops the behaviors below it",
			minRisk:          report.MEDIUM,
			wantRemoved:      []string{"/app/gone"},
			wantAdded:        []string{"/app/new"},
			wantIDs:          []string{"fs/path/tmp", "net/socket/connect"},
			wantPreviousRisk: report.HIGH,
			wantRisk:         report.HIGH,
		},
		{
			name:             "rule categories keep their behaviors and rescore the files",
			categories:       []string{"net"},
			wantAdded:        []string{"/app/new"},
			wantIDs:          []string{"net/socket/connect", "net/url/embedded"},
			wantPreviousRisk: report.LOW,
			wantRisk:         report.MEDIUM,
		},
		{
			name:             "the minimum risk applies before the rule categories",
			minRisk:          report.MEDIUM,
			categories:       []string{"net"},
			wantAdded:        []string{"/app/new"},
			wantIDs:          []string{"net/socket/connect"},
			wantPreviousRisk: report.HARMLESS,
			wantRisk:         report.MEDIUM,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := malcontent.Config{Report: true, MinFileRisk: report.LOW, MinRisk: tt.minRisk, RuleCategories: tt.categories, ScanPaths: []string{src, dest}}
			res, err := Diff(t.Context(), c, nil)
			if err != nil {
				t.Fatalf("Diff: got error = %v, want nil", err)
			}
			diffTestAssertKeys(t, res.Diff, tt.wantRemoved, tt.wantAdded, []string{"/app/changed"})
			fr, ok := res.Diff.Modified.Get("/app/changed")
			if !ok {
				t.Fatal("Modified /app/changed: got none, want the change")
			}
			var ids []string
			for _, b := range fr.Behaviors {
				if !b.DiffAdded || b.DiffRemoved {
					t.Errorf("behavior %q: got added = %t, removed = %t, want only added", b.ID, b.DiffAdded, b.DiffRemoved)
				}
				ids = append(ids, b.ID)
			}
			if !slices.Equal(ids, tt.wantIDs) {
				t.Errorf("added behaviors: got = %q, want = %q", ids, tt.wantIDs)
			}
			if fr.PreviousRiskScore != tt.wantPreviousRisk || fr.RiskScore != tt.wantRisk {
				t.Errorf("risk: got = %d -> %d, want = %d -> %d", fr.PreviousRiskScore, fr.RiskScore, tt.wantPreviousRisk, tt.wantRisk)
			}
		})
	}
}

// TestFilterReportFilesRescores checks that filterReportFiles scores each
// file from the behaviors that meet the minimum risk, as report generation
// does, and that the category filter then trims what the minimum risk keeps.
func TestFilterReportFilesRescores(t *testing.T) {
	t.Parallel()
	b := func(id string, risk int) *malcontent.Behavior { return &malcontent.Behavior{ID: id, RiskScore: risk} }
	tests := []struct {
		name       string
		behaviors  []*malcontent.Behavior
		risk       int // the file's risk in the report
		minRisk    int
		categories []string
		wantIDs    []string
		wantRisk   int
	}{
		{
			name:      "a minimum risk below the riskiest behavior keeps the file's risk",
			behaviors: []*malcontent.Behavior{b("exec/shell/command", report.HIGH), b("net/http/get", report.LOW)},
			risk:      report.HIGH,
			minRisk:   report.MEDIUM,
			wantIDs:   []string{"exec/shell/command"},
			wantRisk:  report.HIGH,
		},
		{
			name:      "a minimum risk above every behavior leaves no risk",
			behaviors: []*malcontent.Behavior{b("fs/path/tmp", report.MEDIUM), b("net/http/get", report.LOW)},
			risk:      report.MEDIUM,
			minRisk:   report.HIGH,
			wantRisk:  report.HARMLESS,
		},
		{
			name:      "a raise to CRITICAL for many HIGH behaviors stays while they are kept",
			behaviors: []*malcontent.Behavior{b("exec/a", report.HIGH), b("net/b", report.HIGH), b("fs/c", report.LOW)},
			risk:      report.CRITICAL,
			minRisk:   report.MEDIUM,
			wantIDs:   []string{"exec/a", "net/b"},
			wantRisk:  report.CRITICAL,
		},
		{
			name:      "a raise to CRITICAL for many HIGH behaviors goes when the minimum risk drops them",
			behaviors: []*malcontent.Behavior{b("exec/a", report.HIGH), b("net/b", report.HIGH)},
			risk:      report.CRITICAL,
			minRisk:   report.CRITICAL,
			wantRisk:  report.HARMLESS,
		},
		{
			name:       "the categories trim what the minimum risk keeps",
			behaviors:  []*malcontent.Behavior{b("exec/a", report.HIGH), b("net/b", report.MEDIUM), b("net/c", report.LOW)},
			risk:       report.HIGH,
			minRisk:    report.MEDIUM,
			categories: []string{"net"},
			wantIDs:    []string{"net/b"},
			wantRisk:   report.MEDIUM,
		},
		{
			name:      "no filters leave the report alone",
			behaviors: []*malcontent.Behavior{b("net/b", report.MEDIUM)},
			risk:      report.HIGH,
			wantIDs:   []string{"net/b"},
			wantRisk:  report.HIGH,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fr := &malcontent.FileReport{Path: "/app", Behaviors: tt.behaviors, RiskScore: tt.risk, RiskLevel: report.RiskLevels[tt.risk]}
			filterReportFiles(malcontent.Config{MinRisk: tt.minRisk, RuleCategories: tt.categories}, map[string]*malcontent.FileReport{"/app": fr})
			var ids []string
			for _, b := range fr.Behaviors {
				ids = append(ids, b.ID)
			}
			if !slices.Equal(ids, tt.wantIDs) {
				t.Errorf("behaviors: got = %q, want = %q", ids, tt.wantIDs)
			}
			if fr.RiskScore != tt.wantRisk || fr.RiskLevel != report.RiskLevels[tt.wantRisk] {
				t.Errorf("risk: got = %d (%s), want = %d (%s)", fr.RiskScore, fr.RiskLevel, tt.wantRisk, report.RiskLevels[tt.wantRisk])
			}
		})
	}
}

// TestDiffReportsReadTheTargetBeforeFiltering checks that a report's target,
// the image or archive that holds its entries, is read from the report as
// written: a file outside the image whose findings the category filter
// removes keeps its own path instead of taking the image's.
func TestDiffReportsReadTheTargetBeforeFiltering(t *testing.T) {
	t.Parallel()
	root := diffTestTempDir(t)
	src, dest := filepath.Join(root, "src.json"), filepath.Join(root, "dest.json")
	const image = "cgr.dev/example/app:latest"
	write := func(path string, configIDs ...string) {
		config := &malcontent.FileReport{Path: "/etc/app.conf", RiskScore: report.LOW}
		for _, id := range configIDs {
			config.Behaviors = append(config.Behaviors, &malcontent.Behavior{ID: id, RiskScore: report.LOW})
		}
		diffTestWriteReport(t, path, map[string]*malcontent.FileReport{
			image + " ∴ /bin/app": {Path: image + " ∴ /bin/app", RiskScore: report.LOW, Behaviors: []*malcontent.Behavior{{ID: "net/http/get", RiskScore: report.LOW}}},
			"/etc/app.conf":       config,
		})
	}
	write(src, "fs/file/read")
	write(dest, "fs/file/read", "fs/file/write")

	c := malcontent.Config{Report: true, MinFileRisk: report.HARMLESS, RuleCategories: []string{"net"}, ScanPaths: []string{src, dest}}
	res, err := Diff(t.Context(), c, nil)
	if err != nil {
		t.Fatalf("Diff: got error = %v, want nil", err)
	}
	keys := diffTestKeys(res.Diff.Modified)
	if !slices.Contains(keys, "/etc/app.conf") || slices.ContainsFunc(keys, func(k string) bool { return strings.HasSuffix(k, " ∴ /etc/app.conf") }) {
		t.Errorf("Modified keys: got = %q, want /etc/app.conf under its own path", keys)
	}
}

// diffReportTestBefore and diffReportTestAfter are two versions of a script
// whose behaviors span several rule categories and risks; only the second
// has networking behaviors.
const (
	diffReportTestBefore = `import os

def cleanup():
    os.remove("/tmp/notes")
`
	diffReportTestAfter = `import base64, os, socket, urllib.request

def beacon():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("example.com", 4444))
    return urllib.request.urlopen("http://example.com/x")

def cleanup():
    os.remove("/tmp/notes")

def stash():
    return base64.b64decode("aGVsbG8=")
`
)

// diffReportTestSummary returns what a diff of two files reports: each file
// removed, added or modified, by base name, with its risk before and after,
// followed by each behavior added or removed.
func diffReportTestSummary(t *testing.T, c malcontent.Config) []string {
	t.Helper()
	res, err := Diff(t.Context(), c, nil)
	if err != nil {
		t.Fatalf("Diff(%q): got error = %v, want nil", c.ScanPaths, err)
	}
	var summary []string
	for _, section := range []struct {
		name string
		frs  *malcontent.OrderedFileReports
	}{{"removed", res.Diff.Removed}, {"added", res.Diff.Added}, {"modified", res.Diff.Modified}} {
		for e := section.frs.Oldest(); e != nil; e = e.Next() {
			fr := e.Value
			summary = append(summary, fmt.Sprintf("%s %s: risk %d -> %d", section.name, filepath.Base(fr.Path), fr.PreviousRiskScore, fr.RiskScore))
			for _, b := range fr.Behaviors {
				summary = append(summary, fmt.Sprintf("added=%t removed=%t %s", b.DiffAdded, b.DiffRemoved, b.ID))
			}
		}
	}
	return summary
}

// TestDiffReportsMatchScannedDiffs checks that diffing the reports of two
// files, written with every behavior they hold, shows what diffing the files
// themselves shows under the same minimum risk and rule categories.
func TestDiffReportsMatchScannedDiffs(t *testing.T) {
	t.Parallel()
	root := diffTestTempDir(t)
	before, after := filepath.Join(root, "before.py"), filepath.Join(root, "after.py")
	diffTestWriteFile(t, before, diffReportTestBefore)
	diffTestWriteFile(t, after, diffReportTestAfter)

	// writeReport writes the JSON report of a scan of path that keeps every
	// behavior, as mal --min-risk=any --format=json analyze does.
	writeReport := func(path string) string {
		c := diffTestConfig(t)
		c.ScanPaths = []string{path}
		r, err := Scan(t.Context(), c)
		if err != nil {
			t.Fatalf("Scan(%s): %v", path, err)
		}
		var out bytes.Buffer
		rnd, err := render.New("json", &out)
		if err != nil {
			t.Fatalf("render.New: %v", err)
		}
		if err := rnd.Full(t.Context(), nil, r); err != nil {
			t.Fatalf("Full: %v", err)
		}
		reportPath := path + ".json"
		diffTestWriteFile(t, reportPath, out.String())
		return reportPath
	}
	beforeReport, afterReport := writeReport(before), writeReport(after)

	tests := []struct {
		name       string
		minRisk    int
		categories []string
	}{
		{name: "without filters"},
		{name: "minimum risk", minRisk: report.MEDIUM},
		{name: "minimum risk above every behavior", minRisk: report.HIGH},
		{name: "rule categories", categories: []string{"net"}},
		{name: "minimum risk and rule categories", minRisk: report.MEDIUM, categories: []string{"net", "fs"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := diffTestConfig(t)
			c.MinFileRisk, c.MinRisk, c.RuleCategories = report.LOW, tt.minRisk, tt.categories
			c.ScanPaths = []string{before, after}
			scanned := diffReportTestSummary(t, c)
			c.Report, c.ScanPaths = true, []string{beforeReport, afterReport}
			reported := diffReportTestSummary(t, c)
			if !slices.Equal(reported, scanned) {
				t.Errorf("diff of the reports: got = %q, want = %q, the diff of the files", reported, scanned)
			}
		})
	}
}
