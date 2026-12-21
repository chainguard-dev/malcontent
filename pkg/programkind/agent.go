// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package programkind

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/gabriel-vasile/mimetype"
)

// MIMEAgentInstructions is the MIME type given to coding-agent instruction
// files (AGENTS.md, CLAUDE.md, .cursorrules and the like). These are
// Markdown or plain text, which is otherwise a data file, but coding agents
// act on them as instructions, and any package can ship one. They are
// scanned by default; reports keep only the matches of rules scoped to them
// (see report.classify) unless data files are included.
const MIMEAgentInstructions = "text/x-agent-instructions"

// agentInstructionNames are file names that coding agents load as
// instructions wherever they appear in a tree. Names are compared exactly, as
// agents look them up: docs/agents.md or docs/providers/gemini.md is
// documentation.
var agentInstructionNames = []string{
	".clinerules",
	".cursorrules",
	".goosehints",
	".roorules",
	".windsurfrules",
	"AGENT.md",
	"AGENTS.md",
	"AGENTS.override.md",
	"CLAUDE.local.md",
	"CLAUDE.md",
	"GEMINI.md",
}

// agentInstructionDirs are directories in which coding agents load a file as
// instructions: one named name directly in dir, or any whose name ends in ext
// at any depth below dir, as Copilot reads .github/instructions/a/b.instructions.md.
var agentInstructionDirs = []struct {
	dir  string
	ext  string
	name string
}{
	{dir: ".amazonq/rules", ext: ".md"},
	{dir: ".claude/rules", ext: ".md"},
	{dir: ".clinerules", ext: ".md"},
	{dir: ".cursor/rules", ext: ".mdc"},
	{dir: ".github", name: "copilot-instructions.md"},
	{dir: ".github/instructions", ext: ".instructions.md"},
	{dir: ".junie", name: "guidelines.md"},
	{dir: ".kiro/steering", ext: ".md"},
	{dir: ".roo/rules", ext: ".md"},
	{dir: ".windsurf/rules", ext: ".md"},
}

// IsAgentInstructions reports whether path names a coding-agent instruction
// file.
func IsAgentInstructions(path string) bool {
	path = filepath.ToSlash(path)
	dir, base := "/", path
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		dir, base = "/"+path[:i], path[i+1:]
	}
	if slices.Contains(agentInstructionNames, base) {
		return true
	}
	for _, d := range agentInstructionDirs {
		in := strings.HasSuffix(dir, "/"+d.dir)
		if d.name != "" && in && base == d.name {
			return true
		}
		below := in || strings.Contains(dir+"/", "/"+d.dir+"/")
		if d.ext != "" && below && len(base) > len(d.ext) && strings.HasSuffix(base, d.ext) {
			return true
		}
	}
	return false
}

// agentInstructions returns the instruction kind for a text file at path that
// IsAgentInstructions names, and nil for any other file. Any text counts,
// JSON included, since agents read the file as text. The extension stays
// empty, as for the data file it would otherwise be, so rules scoped by
// filetypes still apply when data files are included.
func agentInstructions(path string, fc []byte) *FileType {
	if !IsAgentInstructions(path) || !isText(mimetype.Detect(fc)) {
		return nil
	}
	return &FileType{MIME: MIMEAgentInstructions}
}

// isText reports whether m is text/plain or a kind derived from it, such as
// JSON, HTML or XML.
func isText(m *mimetype.MIME) bool {
	for ; m != nil; m = m.Parent() {
		if m.Is("text/plain") {
			return true
		}
	}
	return false
}
