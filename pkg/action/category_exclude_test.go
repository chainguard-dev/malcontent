// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/chainguard-dev/malcontent/pkg/malcontent"
	"github.com/chainguard-dev/malcontent/pkg/report"
	"github.com/puzpuzpuz/xsync/v4"
)

func TestFilterBehaviorsByCategoryExcludes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		ids      []string
		cats     []string
		excluded []string
		wantIDs  []string
	}{
		{
			name:     "an excluded category drops its behaviors and keeps the rest",
			ids:      []string{"exfil/foo", "net/http/get", "fs/read"},
			excluded: []string{"net"},
			wantIDs:  []string{"exfil/foo", "fs/read"},
		},
		{
			name:     "an excluded category drops the behaviors below it",
			ids:      []string{"net/http/get", "net/http/post", "net/socket/listen"},
			excluded: []string{"net/http"},
			wantIDs:  []string{"net/socket/listen"},
		},
		{
			name:     "an excluded category drops a rule ID equal to it",
			ids:      []string{"exfil", "exfil/foo", "net/http"},
			excluded: []string{"exfil"},
			wantIDs:  []string{"net/http"},
		},
		{
			name:     "an excluded category respects the prefix boundary",
			ids:      []string{"exfil/foo", "exfiltrate/foo", "exfil/stealerz/foo"},
			excluded: []string{"exfil/stealer", "exfil/foo"},
			wantIDs:  []string{"exfiltrate/foo", "exfil/stealerz/foo"},
		},
		{
			name:     "several excluded categories drop the behaviors of each",
			ids:      []string{"exfil/foo", "net/http/get", "fs/read"},
			excluded: []string{"exfil", "fs"},
			wantIDs:  []string{"net/http/get"},
		},
		{
			name:     "an exclusion wins over a broader category",
			ids:      []string{"net/http/get", "net/url/request", "fs/read"},
			cats:     []string{"net"},
			excluded: []string{"net/url"},
			wantIDs:  []string{"net/http/get"},
		},
		{
			name:     "excluding a selected category leaves nothing",
			ids:      []string{"net/http/get", "fs/read"},
			cats:     []string{"net"},
			excluded: []string{"net"},
			wantIDs:  []string{},
		},
		{
			name:     "an empty excluded category drops nothing",
			ids:      []string{"exfil/foo", ""},
			excluded: []string{""},
			wantIDs:  []string{"exfil/foo", ""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			bs := make([]*malcontent.Behavior, 0, len(tt.ids))
			for _, id := range tt.ids {
				bs = append(bs, &malcontent.Behavior{ID: id})
			}
			got, dropped := FilterBehaviorsByCategory(bs, tt.cats, tt.excluded)
			if !slices.Equal(categoryTestIDs(got), tt.wantIDs) {
				t.Errorf("kept IDs: got = %q, want = %q", categoryTestIDs(got), tt.wantIDs)
			}
			if want := len(tt.ids) - len(tt.wantIDs); dropped != want {
				t.Errorf("dropped: got = %d, want = %d", dropped, want)
			}
		})
	}
}

// TestTrimFileReportExcludes checks that excluded categories trim a file's
// behaviors, count the ones they drop, and rescore the file from the rest.
func TestTrimFileReportExcludes(t *testing.T) {
	t.Parallel()
	b := func(id string, risk int) *malcontent.Behavior { return &malcontent.Behavior{ID: id, RiskScore: risk} }
	tests := []struct {
		name         string
		behaviors    []*malcontent.Behavior
		risk         int // the file's risk before filtering
		skipped      string
		cats         []string
		excluded     []string
		want         bool
		wantIDs      []string
		wantRisk     int
		wantFiltered int
	}{
		{
			name:         "excluding the riskiest behavior lowers the file's risk",
			behaviors:    []*malcontent.Behavior{b("exec/shell/exec", report.MEDIUM), b("net/download/fetch", report.HIGH)},
			risk:         report.HIGH,
			excluded:     []string{"net"},
			want:         true,
			wantIDs:      []string{"exec/shell/exec"},
			wantRisk:     report.MEDIUM,
			wantFiltered: 1,
		},
		{
			name:         "excluding every behavior leaves no risk",
			behaviors:    []*malcontent.Behavior{b("net/a", report.HIGH)},
			risk:         report.HIGH,
			excluded:     []string{"net"},
			wantIDs:      []string{},
			wantRisk:     report.HARMLESS,
			wantFiltered: 1,
		},
		{
			name:         "a raise to CRITICAL for many HIGH behaviors goes when one is excluded",
			behaviors:    []*malcontent.Behavior{b("net/a", report.HIGH), b("exec/b", report.HIGH)},
			risk:         report.CRITICAL,
			excluded:     []string{"exec"},
			want:         true,
			wantIDs:      []string{"net/a"},
			wantRisk:     report.HIGH,
			wantFiltered: 1,
		},
		{
			name:         "a raise to CRITICAL for many HIGH behaviors stays while all are kept",
			behaviors:    []*malcontent.Behavior{b("net/a", report.HIGH), b("net/b", report.HIGH), b("fs/c", report.LOW)},
			risk:         report.CRITICAL,
			excluded:     []string{"fs"},
			want:         true,
			wantIDs:      []string{"net/a", "net/b"},
			wantRisk:     report.CRITICAL,
			wantFiltered: 1,
		},
		{
			name:         "categories and excluded categories apply together",
			behaviors:    []*malcontent.Behavior{b("net/http/get", report.MEDIUM), b("net/url/request", report.HIGH), b("fs/read", report.LOW)},
			risk:         report.HIGH,
			cats:         []string{"net"},
			excluded:     []string{"net/url"},
			want:         true,
			wantIDs:      []string{"net/http/get"},
			wantRisk:     report.MEDIUM,
			wantFiltered: 2,
		},
		{
			name:      "an exclusion that matches nothing leaves the report alone",
			behaviors: []*malcontent.Behavior{b("net/a", report.MEDIUM)},
			risk:      report.HIGH,
			excluded:  []string{"exec"},
			want:      true,
			wantIDs:   []string{"net/a"},
			wantRisk:  report.HIGH,
		},
		{
			name:      "a skipped report is left untouched",
			behaviors: []*malcontent.Behavior{b("net/a", report.MEDIUM)},
			risk:      report.MEDIUM,
			skipped:   "zero-sized file",
			excluded:  []string{"net"},
			want:      true,
			wantIDs:   []string{"net/a"},
			wantRisk:  report.MEDIUM,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fr := &malcontent.FileReport{Behaviors: tt.behaviors, RiskScore: tt.risk, RiskLevel: report.RiskLevels[tt.risk], Skipped: tt.skipped}
			if got := TrimFileReport(fr, tt.cats, tt.excluded); got != tt.want {
				t.Errorf("TrimFileReport: got = %v, want = %v", got, tt.want)
			}
			if got := categoryTestIDs(fr.Behaviors); !slices.Equal(got, tt.wantIDs) {
				t.Errorf("behavior IDs: got = %q, want = %q", got, tt.wantIDs)
			}
			if fr.RiskScore != tt.wantRisk || fr.RiskLevel != report.RiskLevels[tt.wantRisk] {
				t.Errorf("risk: got = %d (%s), want = %d (%s)", fr.RiskScore, fr.RiskLevel, tt.wantRisk, report.RiskLevels[tt.wantRisk])
			}
			if fr.FilteredBehaviors != tt.wantFiltered {
				t.Errorf("FilteredBehaviors: got = %d, want = %d", fr.FilteredBehaviors, tt.wantFiltered)
			}
		})
	}
}

// TestApplyCategoryFilterExcludes checks that excluded categories trim every
// file of a report, and that only selected categories remove the files left
// without behaviors.
func TestApplyCategoryFilterExcludes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		cats     []string
		excluded []string
		wantKeys []string
		wantIDs  map[string][]string
	}{
		{
			name:     "excluded categories alone keep the files they empty, rescored",
			excluded: []string{"net"},
			wantKeys: []string{"/mixed", "/skipped", "/url-only"},
			wantIDs:  map[string][]string{"/mixed": {"fs/file/read"}, "/skipped": {}, "/url-only": {}},
		},
		{
			name:     "selected categories remove the files an exclusion empties",
			cats:     []string{"net"},
			excluded: []string{"net/url"},
			wantKeys: []string{"/mixed", "/skipped"},
			wantIDs:  map[string][]string{"/mixed": {"net/http/get"}, "/skipped": {}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := &malcontent.Report{Files: xsync.NewMap[string, *malcontent.FileReport]()}
			r.Files.Store("/mixed", scanTestMatchReport(report.MEDIUM, "fs/file/read", "net/http/get"))
			r.Files.Store("/skipped", &malcontent.FileReport{Path: "/skipped", Skipped: "zero-sized file"})
			r.Files.Store("/url-only", scanTestMatchReport(report.MEDIUM, "net/url/request"))

			ApplyCategoryFilter(r, tt.cats, tt.excluded)

			if got := scanTestKeys(r.Files); !slices.Equal(got, tt.wantKeys) {
				t.Fatalf("report keys: got = %q, want = %q", got, tt.wantKeys)
			}
			r.Files.Range(func(key string, fr *malcontent.FileReport) bool {
				if got := categoryTestIDs(fr.Behaviors); !slices.Equal(got, tt.wantIDs[key]) {
					t.Errorf("%s behavior IDs: got = %q, want = %q", key, got, tt.wantIDs[key])
				}
				if len(fr.Behaviors) == 0 && fr.Skipped == "" && fr.RiskScore != report.HARMLESS {
					t.Errorf("%s risk: got = %d, want = %d for a file left without behaviors", key, fr.RiskScore, report.HARMLESS)
				}
				return true
			})
		})
	}
}

// excludeTestTarget is a scan path holding the NPM fixture, which matches
// rules in several categories, as one package.json.
type excludeTestTarget struct {
	name string
	path string
}

// excludeTestTargets returns the NPM fixture as a file in a directory and as
// a member of a zip archive.
func excludeTestTargets(t *testing.T) []excludeTestTarget {
	t.Helper()
	root := t.TempDir()
	payload := readTestFile(t, scanTestNPMFixture)
	archive := filepath.Join(root, "app.zip")
	buildZipFile(t, archive, map[string][]byte{"package/package.json": payload})
	return []excludeTestTarget{
		{name: "scanned file", path: filepath.Dir(scanTestWriteFile(t, filepath.Join(root, "app", "package.json"), payload))},
		{name: "archive member", path: archive},
	}
}

// excludeTestScan scans path with the excluded categories and the minimum
// file risk, and returns the report of the package.json it holds, or nil if
// the scan's report leaves it out.
func excludeTestScan(t *testing.T, path string, excluded []string, minFileRisk int) *malcontent.FileReport {
	t.Helper()
	yrs, rfs := scanTestRules(t)
	c := malcontent.Config{Concurrency: 1, ExcludeRuleCategories: excluded, MinFileRisk: minFileRisk, Rules: yrs, RuleFS: rfs, ScanPaths: []string{path}}
	r, err := Scan(t.Context(), c)
	if err != nil {
		t.Fatalf("Scan(%s): %v", path, err)
	}
	var found []*malcontent.FileReport
	r.Files.Range(func(key string, fr *malcontent.FileReport) bool {
		if strings.HasSuffix(key, "package.json") {
			found = append(found, fr)
		}
		return true
	})
	switch len(found) {
	case 0:
		return nil
	case 1:
		return found[0]
	default:
		t.Fatalf("Scan(%s): got %d reports for package.json, want at most 1 (keys %q)", path, len(found), scanTestKeys(r.Files))
		return nil
	}
}

// excludeTestCategories returns the top-level category of every behavior
// that an unfiltered scan of path reports for its package.json.
func excludeTestCategories(t *testing.T, path string) []string {
	t.Helper()
	fr := excludeTestScan(t, path, nil, report.HARMLESS)
	if fr == nil || len(fr.Behaviors) == 0 {
		t.Fatalf("fixture precondition: Scan(%s): got no behaviors for package.json", path)
	}
	var categories []string
	for _, b := range fr.Behaviors {
		if category, _, _ := strings.Cut(b.ID, "/"); !slices.Contains(categories, category) {
			categories = append(categories, category)
		}
	}
	return categories
}

// TestScanExcludesRuleCategories checks that a scan drops the behaviors of
// excluded categories from a scanned file and from an archive member, and
// rescores each from the behaviors it keeps.
func TestScanExcludesRuleCategories(t *testing.T) {
	t.Parallel()
	excluded := []string{"exfil", "3P"}
	for _, tt := range excludeTestTargets(t) {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			all := excludeTestScan(t, tt.path, nil, report.HARMLESS)
			if all == nil || !slices.ContainsFunc(all.Behaviors, func(b *malcontent.Behavior) bool { return MatchesAnyCategory(b.ID, excluded) }) {
				t.Fatalf("fixture precondition: package.json has no behaviors in %q", excluded)
			}

			fr := excludeTestScan(t, tt.path, excluded, report.HARMLESS)
			if fr == nil || len(fr.Behaviors) == 0 {
				t.Fatalf("behaviors: got none, want those of %q outside %q", categoryTestIDs(all.Behaviors), excluded)
			}
			highest := 0
			for _, b := range fr.Behaviors {
				if MatchesAnyCategory(b.ID, excluded) {
					t.Errorf("behavior %q: got it, want every behavior in %q excluded", b.ID, excluded)
				}
				highest = max(highest, b.RiskScore)
			}
			if got, want := fr.FilteredBehaviors-all.FilteredBehaviors, len(all.Behaviors)-len(fr.Behaviors); got != want {
				t.Errorf("filtered behaviors: got %d more than an unfiltered scan, want %d more", got, want)
			}
			if fr.RiskScore != highest || fr.RiskLevel != report.RiskLevels[highest] {
				t.Errorf("risk: got = %d (%s), want = %d (%s), the highest kept behavior's", fr.RiskScore, fr.RiskLevel, highest, report.RiskLevels[highest])
			}
		})
	}
}

// TestScanExcludedCategoriesLeaveEmptiedFilesToMinFileRisk checks that a
// file whose every behavior is excluded is reported as a file without
// findings: kept at the lowest minimum file risk, and left out above it.
func TestScanExcludedCategoriesLeaveEmptiedFilesToMinFileRisk(t *testing.T) {
	t.Parallel()
	for _, tt := range excludeTestTargets(t) {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			excluded := excludeTestCategories(t, tt.path)

			fr := excludeTestScan(t, tt.path, excluded, report.HARMLESS)
			if fr == nil {
				t.Fatalf("report with %q excluded and no minimum file risk: got none, want the file without findings", excluded)
			}
			if len(fr.Behaviors) != 0 || fr.RiskScore != report.HARMLESS || fr.RiskLevel != report.RiskLevels[report.HARMLESS] {
				t.Errorf("report: got behaviors %q at risk %d (%s), want none at risk %d (%s)", categoryTestIDs(fr.Behaviors), fr.RiskScore, fr.RiskLevel, report.HARMLESS, report.RiskLevels[report.HARMLESS])
			}
			if fr := excludeTestScan(t, tt.path, excluded, report.LOW); fr != nil {
				t.Errorf("report with %q excluded and a LOW minimum file risk: got behaviors %q, want the file left out", excluded, categoryTestIDs(fr.Behaviors))
			}
		})
	}
}

// TestScanExitFirstHitJudgesExcludedCategories checks that --exit-first-hit
// judges what the excluded categories leave of a scanned file and of an
// archive member: a hit whose every behavior is excluded is no match, and
// nothing is rendered for it.
func TestScanExitFirstHitJudgesExcludedCategories(t *testing.T) {
	t.Parallel()
	yrs, rfs := scanTestRules(t)
	for _, tt := range excludeTestTargets(t) {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			excluded := excludeTestCategories(t, tt.path)

			rnd := &scanTestRenderer{}
			c := malcontent.Config{Concurrency: 1, ExcludeRuleCategories: excluded, ExitFirstHit: true, Renderer: rnd, Rules: yrs, RuleFS: rfs, ScanPaths: []string{tt.path}}
			if _, err := Scan(t.Context(), c); err != nil {
				t.Fatalf("Scan with %q excluded: got error = %v, want no match", excluded, err)
			}
			if got := rnd.rendered(); len(got) != 0 {
				t.Errorf("rendered reports: got = %d, want = 0", len(got))
			}
		})
	}
}
