// Coding-agent instruction files (AGENTS.md, AGENTS.override.md, CLAUDE.md, .cursorrules and the
// like) are prose that agents act on as instructions, and any package can ship
// one. A malicious one needs no code: it asks the agent to run, read or send
// something. These rules read that prose, and only in those files: their
// path_include lists the same files as programkind.IsAgentInstructions.
//
// Each behavior is in its own file, so each has its own report ID: one
// behavior in a file does not hide another, in a report or a diff.

rule agent_instructions_decode_and_run: high {
  meta:
    description  = "agent instructions decode a payload and run it"
    path_include = "AGENTS.md,AGENTS.override.md,AGENT.md,CLAUDE.md,CLAUDE.local.md,GEMINI.md,.clinerules,.cursorrules,.goosehints,.roorules,.windsurfrules,.github/copilot-instructions.md,.github/instructions/*.instructions.md,.amazonq/rules/*.md,.clinerules/*.md,.cursor/rules/*.mdc,.junie/guidelines.md,.claude/rules/*.md,.kiro/steering/*.md,.roo/rules/*.md,.windsurf/rules/*.md"

  strings:
    $b64_sh  = /\bbase64\s+(-d|--decode|-D)\b([^\n;&|]|&[^&\n]){0,60}\|\s{0,2}(sudo\s+)?(ba|z|da|k)?sh\b/
    $b64_py  = /(b64decode\(|atob\(|Buffer\.from\([^)\n]{0,100}base64)[^\n]{0,200}(^|[^.\w])(exec|eval|Function)\(/
    $b64_arg = /(^|[^.\w])(exec|eval|Function)\([^\n]{0,60}(b64decode\(|atob\(|Buffer\.from\([^)\n]{0,100}base64)/

  condition:
    any of them
}
