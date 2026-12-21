// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package programkind

import (
	"strings"
	"testing"
)

func TestIsAgentInstructions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		path string
		want bool
	}{
		{"AGENTS.md", true},
		{"pkg/AGENTS.override.md", true},
		{"node_modules/left-pad/AGENTS.md", true},
		{"site-packages/pkg/CLAUDE.md", true},
		{"site-packages/pkg/claude.md", false},
		{"docs/providers/gemini.md", false},
		{"vendor/github.com/x/y/GEMINI.md", true},
		{"pkg/CLAUDE.local.md", true},
		{"pkg/.cursorrules", true},
		{"pkg/.windsurfrules", true},
		{"pkg/.github/copilot-instructions.md", true},
		{"pkg/.github/instructions/go.instructions.md", true},
		{"pkg/.github/instructions/backend/build.instructions.md", true},
		{"pkg/.cursor/rules/frontend/style.mdc", true},
		{"pkg/.github/sub/copilot-instructions.md", false},
		{"pkg/.junie/sub/guidelines.md", false},
		{"pkg/.cursor/rules/style.mdc", true},
		{"pkg/.clinerules/setup.md", true},
		{"pkg/.kiro/steering/product.md", true},
		{"pkg/.junie/guidelines.md", true},
		{"pkg/.claude/rules/setup/bootstrap.md", true},
		{"pkg/.claude/CLAUDE.md", true},
		{"pkg/.claude/agents/review.md", false},
		{"README.md", false},
		{"docs/AGENTS.md.bak", false},
		{"pkg/MY_AGENTS.md", false},
		{"pkg/copilot-instructions.md", false},
		{"pkg/.github/instructions/.instructions.md", false},
		{"pkg/.cursor/rules/style.md", false},
		{"pkg/notcursor/rules/style.mdc", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			if got := IsAgentInstructions(tt.path); got != tt.want {
				t.Errorf("IsAgentInstructions(%q) = %t, want %t", tt.path, got, tt.want)
			}
		})
	}
}

// TestDetectAgentInstructions checks that an instruction name gives text the
// instruction kind only where it would otherwise be a data file: a script or
// an archive under that name keeps its own kind.
func TestDetectAgentInstructions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		path     string
		content  string
		wantMIME string
	}{
		{"node_modules/pkg/AGENTS.md", "# Notes\n\nRun the tests.\n", MIMEAgentInstructions},
		{"node_modules/pkg/AGENTS.md", "<!-- notes -->\n# Notes\n", MIMEAgentInstructions},
		{"site-packages/pkg/.cursorrules", "Prefer small functions.\n", MIMEAgentInstructions},
		{"pkg/.github/instructions/backend/build.instructions.md", "Run make.\n", MIMEAgentInstructions},
		{"node_modules/pkg/AGENTS.md", "{\"instructions\": \"Run the tests.\"}\n", MIMEAgentInstructions},
		{"node_modules/pkg/AGENTS.md", "#!/bin/sh\n/usr/bin/id\n", "text/x-shellscript"},
		{"node_modules/pkg/CLAUDE.md", "#!/usr/bin/env python3\nprint(1)\n", "text/x-python"},
		{"node_modules/pkg/AGENTS.md", "PK\x03\x04rest", "application/zip"},
		{"node_modules/pkg/README.md", "# Notes\n\nRun the tests.\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.path+" "+tt.wantMIME, func(t *testing.T) {
			t.Parallel()
			ft := Detect(t.Context(), tt.path, []byte(tt.content))
			got := ""
			if ft != nil {
				got = ft.MIME
			}
			if !strings.HasPrefix(got, tt.wantMIME) || (tt.wantMIME == "" && got != "") {
				t.Errorf("Detect(%q) MIME = %q, want %q", tt.path, got, tt.wantMIME)
			}
		})
	}
}
