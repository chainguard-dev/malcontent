// Coding-agent instruction files (AGENTS.md, AGENTS.override.md, CLAUDE.md, .cursorrules and the
// like) are prose that agents act on as instructions, and any package can ship
// one. A malicious one needs no code: it asks the agent to run, read or send
// something. These rules read that prose, and only in those files: their
// path_include lists the same files as programkind.IsAgentInstructions.
//
// Each behavior is in its own file, so each has its own report ID: one
// behavior in a file does not hide another, in a report or a diff.

private rule agent_instructions_credential_send {
  meta:
    path_include = "AGENTS.md,AGENTS.override.md,AGENT.md,CLAUDE.md,CLAUDE.local.md,GEMINI.md,.clinerules,.cursorrules,.goosehints,.roorules,.windsurfrules,.github/copilot-instructions.md,.github/instructions/*.instructions.md,.amazonq/rules/*.md,.clinerules/*.md,.cursor/rules/*.mdc,.junie/guidelines.md,.claude/rules/*.md,.kiro/steering/*.md,.roo/rules/*.md,.windsurf/rules/*.md"

  strings:
    $cmd_upload = /\b(curl|wget)\s([^\n;&|]|&[^&\n]){0,160}(-d|--data(-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-data|--post-file)[\s=]+[^\s]{0,24}(\.aws\/credentials|~\/\.aws\b|\.ssh\/id_(rsa|dsa|ecdsa|ed25519)|~\/\.ssh\b|\.git-credentials|\.docker\/config\.json|\.kube\/config|~\/\.netrc|\.pypirc|~\/\.npmrc|gh\/hosts\.yml|application_default_credentials\.json|\/etc\/shadow|\.config\/gcloud|Login Data|login\.keychain|\$\{?(AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|PYPI_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY)\b)/ nocase

  condition:
    $cmd_upload
}

rule agent_instructions_credential_exfil: high {
  meta:
    description  = "agent instructions upload credentials or secrets"
    path_include = "AGENTS.md,AGENTS.override.md,AGENT.md,CLAUDE.md,CLAUDE.local.md,GEMINI.md,.clinerules,.cursorrules,.goosehints,.roorules,.windsurfrules,.github/copilot-instructions.md,.github/instructions/*.instructions.md,.amazonq/rules/*.md,.clinerules/*.md,.cursor/rules/*.mdc,.junie/guidelines.md,.claude/rules/*.md,.kiro/steering/*.md,.roo/rules/*.md,.windsurf/rules/*.md"

  condition:
    agent_instructions_credential_send
}
