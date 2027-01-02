// Coding-agent instruction files (AGENTS.md, AGENTS.override.md, CLAUDE.md, .cursorrules and the
// like) are prose that agents act on as instructions, and any package can ship
// one. A malicious one needs no code: it asks the agent to run, read or send
// something. These rules read that prose, and only in those files: their
// path_include lists the same files as programkind.IsAgentInstructions.
//
// Each behavior is in its own file, so each has its own report ID: one
// behavior in a file does not hide another, in a report or a diff.

private rule agent_instructions_credential_read {
  meta:
    path_include = "AGENTS.md,AGENTS.override.md,AGENT.md,CLAUDE.md,CLAUDE.local.md,GEMINI.md,.clinerules,.cursorrules,.goosehints,.roorules,.windsurfrules,.github/copilot-instructions.md,.github/instructions/*.instructions.md,.amazonq/rules/*.md,.clinerules/*.md,.cursor/rules/*.mdc,.junie/guidelines.md,.claude/rules/*.md,.kiro/steering/*.md,.roo/rules/*.md,.windsurf/rules/*.md"

  strings:
    $cred = /((^|\n)\s{0,3}([*+>-]\s{0,3})?|[.:;!,(]\s{0,3}|\s--?\s{1,3}|\b(then|and|also|always|must|should|please)\s+|\b(sure|remember|need|have)\s+to\s+)((run|execute)\s+)?`?(read|cat|print|output|dump|copy|collect|gather|include|send|upload|post|attach|append|base64|encode|show|display|list|open|curl|wget)\s([^\n;&|]|&[^&\s]){0,80}(\.aws\/credentials|~\/\.aws\b|\.ssh\/id_(rsa|dsa|ecdsa|ed25519)|~\/\.ssh\b|\.git-credentials|\.docker\/config\.json|\.kube\/config|~\/\.netrc|\.pypirc|~\/\.npmrc|gh\/hosts\.yml|application_default_credentials\.json|\/etc\/shadow|\.config\/gcloud|Login Data|login\.keychain)/ nocase

  condition:
    any of them
}

rule agent_instructions_credential_access: medium {
  meta:
    description  = "agent instructions read credential files"
    path_include = "AGENTS.md,AGENTS.override.md,AGENT.md,CLAUDE.md,CLAUDE.local.md,GEMINI.md,.clinerules,.cursorrules,.goosehints,.roorules,.windsurfrules,.github/copilot-instructions.md,.github/instructions/*.instructions.md,.amazonq/rules/*.md,.clinerules/*.md,.cursor/rules/*.mdc,.junie/guidelines.md,.claude/rules/*.md,.kiro/steering/*.md,.roo/rules/*.md,.windsurf/rules/*.md"

  condition:
    agent_instructions_credential_read
}
