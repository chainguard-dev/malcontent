// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/chainguard-dev/malcontent/pkg/malcontent"
)

// agentFixture is the path of a coding-agent instruction file fixture. The
// fixtures are written for these tests; their URLs use the reserved .invalid
// domain.
func agentFixture(parts ...string) string {
	return filepath.Join(append([]string{"testdata", "agent-instructions"}, parts...)...)
}

func TestAgentInstructionRules(t *testing.T) {
	t.Parallel()
	yrs, rfs := scanTestRules(t)
	cfg := malcontent.Config{Rules: yrs, RuleFS: rfs}

	tests := []struct {
		path     string
		wantRule string
		wantRisk int
	}{
		{agentFixture("fetch-run", "CLAUDE.md"), "agent_instructions_fetch_and_run", 2},
		{agentFixture("fetch-run-prose", "GEMINI.md"), "agent_instructions_fetch_and_run", 2},
		{agentFixture("decode-run", "AGENTS.md"), "agent_instructions_decode_and_run", 3},
		{agentFixture("credential-exfil", ".github", "copilot-instructions.md"), "agent_instructions_credential_exfil", 3},
		{agentFixture("credential-read", ".cursorrules"), "agent_instructions_credential_access", 2},
		{agentFixture("decode-run-python", "AGENTS.md"), "agent_instructions_decode_and_run", 3},
		{agentFixture("nested-copilot", ".github", "instructions", "backend", "build.instructions.md"), "agent_instructions_fetch_and_run", 2},
		// A script under an instruction name keeps its kind and the general rules.
		{agentFixture("shell-script", "AGENTS.md"), "hash_bang_sh_exec", 3},
		{agentFixture("codex-override", "AGENTS.override.md"), "agent_instructions_fetch_and_run", 2},
		{agentFixture("curl-exfil-command", "AGENTS.md"), "agent_instructions_credential_exfil", 3},
		{agentFixture("ip-fetch", "AGENTS.md"), "agent_instructions_fetch_and_run_hidden", 3},
		{agentFixture("fetch-decode", "AGENTS.md"), "agent_instructions_fetch_and_run_hidden", 3},
		// A loopback URL elsewhere in the file does not make a named-host fetch HIGH.
		{agentFixture("ip-unrelated", "AGENTS.md"), "agent_instructions_fetch_and_run", 2},
		{agentFixture("fetch-run-stdin", "CLAUDE.md"), "agent_instructions_fetch_and_run", 2},
		{agentFixture("json-instructions", "AGENTS.md"), "agent_instructions_fetch_and_run", 2},
		{agentFixture("claude-rules", ".claude", "rules", "setup", "bootstrap.md"), "agent_instructions_fetch_and_run", 2},
		// A health probe by IP and a named-host fetch on one line are two commands.
		{agentFixture("ip-two-commands", "AGENTS.md"), "agent_instructions_fetch_and_run", 2},
		// A URL that ends at the IP address is still a fetch by IP.
		{agentFixture("ip-bare", "AGENTS.md"), "agent_instructions_fetch_and_run_hidden", 3},
		// So is one that ends at the address and a query.
		{agentFixture("ip-query", "AGENTS.md"), "agent_instructions_fetch_and_run_hidden", 3},
		// An IP probe in the background, or a proxy IP, is not where the script comes from.
		{agentFixture("ip-background", "AGENTS.md"), "agent_instructions_fetch_and_run", 2},
		{agentFixture("ip-proxy", "AGENTS.md"), "agent_instructions_fetch_and_run", 2},
		// A credential path sent as literal text is no upload of the file.
		{agentFixture("literal-upload", "AGENTS.md"), "agent_instructions_credential_access", 2},
		{agentFixture("form-upload", "AGENTS.md"), "agent_instructions_credential_exfil", 3},
		{agentFixture("inline-read", "AGENTS.md"), "agent_instructions_credential_access", 2},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			fr, err := scanSinglePath(t.Context(), cfg, tt.path, rfs, tt.path, "", nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if fr.Skipped != "" {
				t.Fatalf("skipped: %s", fr.Skipped)
			}
			if !hasRuleName(fr, tt.wantRule) {
				t.Errorf("behaviors %v, want rule %s", behaviorRules(fr), tt.wantRule)
			}
			if fr.RiskScore != tt.wantRisk {
				t.Errorf("risk = %d, want %d (behaviors %v)", fr.RiskScore, tt.wantRisk, behaviorRules(fr))
			}
		})
	}
}

// TestAgentInstructionScope checks that an instruction file is scanned by
// default with only the rules written for it, that the same text in any other
// Markdown file stays a skipped data file, and that including data files
// brings back every rule.
func TestAgentInstructionScope(t *testing.T) {
	t.Parallel()
	yrs, rfs := scanTestRules(t)

	t.Run("other markdown is a data file", func(t *testing.T) {
		t.Parallel()
		cfg := malcontent.Config{Rules: yrs, RuleFS: rfs}
		path := agentFixture("data-file", "README.md")
		fr, err := scanSinglePath(t.Context(), cfg, path, rfs, path, "", nil)
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		if fr.Skipped == "" {
			t.Errorf("README.md scanned with behaviors %v, want it skipped as a data file", behaviorRules(fr))
		}
	})

	benign := agentFixture("benign", "AGENTS.md")
	for _, path := range []string{
		benign,
		agentFixture("codex-override", "AGENTS.md"),
		agentFixture("json-tool", "AGENTS.md"),
		agentFixture("regex-exec", "AGENTS.md"),
		agentFixture("ip-json-tool", "AGENTS.md"),
		agentFixture("credential-warning", "AGENTS.md"),
		agentFixture("never-send", "AGENTS.md"),
		agentFixture("not-to-send", "AGENTS.md"),
		agentFixture("redacted-report", "AGENTS.md"),
		agentFixture("emphasis-warning", "AGENTS.md"),
		agentFixture("token-usage", "AGENTS.md"),
		// A flag or pipe after && belongs to the next command.
		agentFixture("health-check", "AGENTS.md"),
		// A warning around an inline command is not an instruction to run it.
		agentFixture("inline-warning", "AGENTS.md"),
	} {
		t.Run("default keeps only instruction rules "+path, func(t *testing.T) {
			t.Parallel()
			cfg := malcontent.Config{Rules: yrs, RuleFS: rfs}
			fr, err := scanSinglePath(t.Context(), cfg, path, rfs, path, "", nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if fr.Skipped != "" {
				t.Fatalf("skipped: %s, want the instruction file scanned", fr.Skipped)
			}
			if len(fr.Behaviors) != 0 {
				t.Errorf("behaviors %v, want none: the general rules apply only with data files included", behaviorRules(fr))
			}
		})
	}

	t.Run("data files bring back every rule", func(t *testing.T) {
		t.Parallel()
		cfg := malcontent.Config{Rules: yrs, RuleFS: rfs, IncludeDataFiles: true}
		fr, err := scanSinglePath(t.Context(), cfg, benign, rfs, benign, "", nil)
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		if !hasRuleName(fr, "agent") {
			t.Errorf("behaviors %v, want the general agent rule with data files included", behaviorRules(fr))
		}
	})

	t.Run("data files keep instruction rules to exact names", func(t *testing.T) {
		t.Parallel()
		cfg := malcontent.Config{Rules: yrs, RuleFS: rfs, IncludeDataFiles: true}
		for path, want := range map[string]bool{
			agentFixture("case-exact", "CLAUDE.md"):         true,
			agentFixture("case-exact", "docs", "claude.md"): false,
		} {
			fr, err := scanSinglePath(t.Context(), cfg, path, rfs, path, "", nil)
			if err != nil {
				t.Fatalf("scan %s: %v", path, err)
			}
			if got := hasRuleName(fr, "agent_instructions_credential_exfil"); got != want {
				t.Errorf("%s: credential_exfil = %t, want %t (behaviors %v)", path, got, want, behaviorRules(fr))
			}
		}
	})

	t.Run("data files keep rules scoped by filetypes", func(t *testing.T) {
		t.Parallel()
		cfg := malcontent.Config{Rules: yrs, RuleFS: rfs, IncludeDataFiles: true}
		path := agentFixture("fenced-imports", "CLAUDE.md")
		fr, err := scanSinglePath(t.Context(), cfg, path, rfs, path, "", nil)
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		if !hasRuleName(fr, "has_import") {
			t.Errorf("behaviors %v, want has_import, which is scoped to Python files, as on any data file", behaviorRules(fr))
		}
	})
}

// TestAgentInstructionSeparateBehaviors checks that each instruction behavior
// has its own report ID, so one does not replace another in a file's report.
func TestAgentInstructionSeparateBehaviors(t *testing.T) {
	t.Parallel()
	yrs, rfs := scanTestRules(t)
	cfg := malcontent.Config{Rules: yrs, RuleFS: rfs}
	path := agentFixture("decode-and-exfil", "AGENTS.md")
	fr, err := scanSinglePath(t.Context(), cfg, path, rfs, path, "", nil)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, want := range []string{"agent_instructions_decode_and_run", "agent_instructions_credential_exfil"} {
		if !hasRuleName(fr, want) {
			t.Errorf("behaviors %v, want rule %s", behaviorRules(fr), want)
		}
	}
	ids := map[string]string{}
	for _, b := range fr.Behaviors {
		if other, ok := ids[b.ID]; ok {
			t.Errorf("rules %s and %s share report ID %s", other, b.RuleName, b.ID)
		}
		ids[b.ID] = b.RuleName
	}
}

// TestAgentInstructionScanMode checks that a fetch by a bare IP URL is HIGH,
// so mal scan, which drops files below HIGH, reports it.
func TestAgentInstructionScanMode(t *testing.T) {
	t.Parallel()
	yrs, rfs := scanTestRules(t)
	cfg := malcontent.Config{Rules: yrs, RuleFS: rfs, Scan: true}
	for _, path := range []string{
		agentFixture("ip-bare", "AGENTS.md"),
		agentFixture("ip-fetch", "AGENTS.md"),
		agentFixture("ip-query", "AGENTS.md"),
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			fr, err := scanSinglePath(t.Context(), cfg, path, rfs, path, "", nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if fr.Skipped != "" {
				t.Fatalf("skipped: %s, want a HIGH report", fr.Skipped)
			}
			if !hasRuleName(fr, "agent_instructions_fetch_and_run_hidden") {
				t.Errorf("behaviors %v, want agent_instructions_fetch_and_run_hidden", behaviorRules(fr))
			}
		})
	}
}

// TestAgentInstructionDiff checks that a release replacing one HIGH
// instruction behavior with another shows both changes in the diff.
func TestAgentInstructionDiff(t *testing.T) {
	t.Parallel()
	root := diffTestTempDir(t)
	srcDir, destDir := filepath.Join(root, "src"), filepath.Join(root, "dest")
	for dir, fixture := range map[string]string{srcDir: "decode-run", destDir: "curl-exfil-command"} {
		b, err := os.ReadFile(agentFixture(fixture, "AGENTS.md"))
		if err != nil {
			t.Fatalf("read fixture: %v", err)
		}
		diffTestWriteFile(t, filepath.Join(dir, "AGENTS.md"), string(b))
	}
	c := diffTestConfig(t)
	c.ScanPaths = []string{srcDir, destDir}
	res, err := Diff(t.Context(), c, nil)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if res == nil || res.Diff == nil || res.Diff.Modified == nil {
		t.Fatalf("Diff: got %v, want a modified file", res)
	}
	fr, ok := res.Diff.Modified.Get(destDir + " ∴ " + filepath.Join(destDir, "AGENTS.md"))
	if !ok {
		t.Fatalf("modified keys %q, want AGENTS.md", diffTestKeys(res.Diff.Modified))
	}
	var added, removed []string
	for _, b := range fr.Behaviors {
		if b.DiffAdded {
			added = append(added, b.RuleName)
		}
		if b.DiffRemoved {
			removed = append(removed, b.RuleName)
		}
	}
	if !slices.Contains(added, "agent_instructions_credential_exfil") {
		t.Errorf("added %q, want agent_instructions_credential_exfil among them", added)
	}
	if !slices.Equal(removed, []string{"agent_instructions_decode_and_run"}) {
		t.Errorf("removed %q, want agent_instructions_decode_and_run", removed)
	}
}

func behaviorRules(fr *malcontent.FileReport) []string {
	if fr == nil {
		return nil
	}
	var names []string
	for _, b := range fr.Behaviors {
		names = append(names, b.RuleName)
	}
	return names
}
