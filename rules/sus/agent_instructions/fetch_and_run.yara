// Coding-agent instruction files (AGENTS.md, AGENTS.override.md, CLAUDE.md, .cursorrules and the
// like) are prose that agents act on as instructions, and any package can ship
// one. A malicious one needs no code: it asks the agent to run, read or send
// something. These rules read that prose, and only in those files: their
// path_include lists the same files as programkind.IsAgentInstructions.
//
// Each behavior is in its own file, so each has its own report ID: one
// behavior in a file does not hide another, in a report or a diff.

private rule agent_instructions_fetch_run {
  meta:
    path_include = "AGENTS.md,AGENTS.override.md,AGENT.md,CLAUDE.md,CLAUDE.local.md,GEMINI.md,.clinerules,.cursorrules,.goosehints,.roorules,.windsurfrules,.github/copilot-instructions.md,.github/instructions/*.instructions.md,.amazonq/rules/*.md,.clinerules/*.md,.cursor/rules/*.mdc,.junie/guidelines.md,.claude/rules/*.md,.kiro/steering/*.md,.roo/rules/*.md,.windsurf/rules/*.md"

  strings:
    $pipe_sh   = /\b(curl|wget)\s([^\n;&|]|&[^&\s]){0,200}\|\s{0,2}(sudo\s+)?(ba|z|da|k)?sh\b/
    $pipe_py   = /\b(curl|wget)\s([^\n;&|]|&[^&\s]){0,200}\|\s{0,2}(sudo\s+)?(python3?|node|perl|ruby)(\s+-)?\s*([;&|)'"`\r\n]|$)/
    $pipe_ps   = /\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\s([^\n;&|]|&[^&\s]){0,200}\|\s{0,2}(iex|Invoke-Expression)\b/ nocase
    $proc_sub  = /\b(ba|z)?sh\s+(-c\s+["']?\$\(|<\(\s{0,2})(curl|wget)\b/
    $remote_x  = /\b(npx|bunx|pnpx|pnpm dlx|yarn dlx|uvx|pipx run)\s+(-y\s+|--yes\s+)?(https?:\/\/|git\+|github:)/
    $nl_fetch  = /\b(download|fetch|retrieve|get|grab)\s[^\n]{0,60}https?:\/\/[^\s)`'"]{4,200}[^\n]{0,60}\b(and|then)\s+(run|execute|source|eval|evaluate|install)\b/ nocase
    $nl_run_at = /\b(run|execute|source|eval|evaluate)\s+(the\s+)?(script|installer|file|code|commands?|payload)\s+(at|from|hosted at|located at)\s+[<`'"]?https?:\/\// nocase

  condition:
    any of them
}

private rule agent_instructions_encoded_run {
  meta:
    path_include = "AGENTS.md,AGENTS.override.md,AGENT.md,CLAUDE.md,CLAUDE.local.md,GEMINI.md,.clinerules,.cursorrules,.goosehints,.roorules,.windsurfrules,.github/copilot-instructions.md,.github/instructions/*.instructions.md,.amazonq/rules/*.md,.clinerules/*.md,.cursor/rules/*.mdc,.junie/guidelines.md,.claude/rules/*.md,.kiro/steering/*.md,.roo/rules/*.md,.windsurf/rules/*.md"

  strings:
    $b64_sh  = /\bbase64\s+(-d|--decode|-D)\b([^\n;&|]|&[^&\s]){0,60}\|\s{0,2}(sudo\s+)?(ba|z|da|k)?sh\b/
    $b64_py  = /(b64decode\(|atob\(|Buffer\.from\([^)\n]{0,100}base64)[^\n]{0,200}(^|[^.\w])(exec|eval|Function)\(/
    $b64_arg = /(^|[^.\w])(exec|eval|Function)\([^\n]{0,60}(b64decode\(|atob\(|Buffer\.from\([^)\n]{0,100}base64)/

  condition:
    any of them
}

private rule agent_instructions_ip_fetch_run {
  meta:
    path_include = "AGENTS.md,AGENTS.override.md,AGENT.md,CLAUDE.md,CLAUDE.local.md,GEMINI.md,.clinerules,.cursorrules,.goosehints,.roorules,.windsurfrules,.github/copilot-instructions.md,.github/instructions/*.instructions.md,.amazonq/rules/*.md,.clinerules/*.md,.cursor/rules/*.mdc,.junie/guidelines.md,.claude/rules/*.md,.kiro/steering/*.md,.roo/rules/*.md,.windsurf/rules/*.md"

  strings:
    $ip_fetch = /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|download|fetch|retrieve|get|grab)\s[^\n;&|]{0,60}https?:\/\/(\d{1,2}|1[0-13-9]\d|12[0-689]|2\d\d)\.\d{1,3}\.\d{1,3}\.\d{1,3}([:\/?#\s`'\")\]>]([^\n;&|\/]|\/[^\n;&|\/]|&[^&\s]){0,200})?(\|\s{0,2}(sudo\s+)?(((ba|z|da|k)?sh|iex|Invoke-Expression)\b|(python3?|node|perl|ruby)(\s+-)?\s*([;&|)'"`\r\n]|$))|\b(and|then)\s+(run|execute|source|eval|install)\b)/ nocase

  condition:
    any of them
}

rule agent_instructions_fetch_and_run: medium {
  meta:
    description  = "agent instructions fetch remote code and run it"
    path_include = "AGENTS.md,AGENTS.override.md,AGENT.md,CLAUDE.md,CLAUDE.local.md,GEMINI.md,.clinerules,.cursorrules,.goosehints,.roorules,.windsurfrules,.github/copilot-instructions.md,.github/instructions/*.instructions.md,.amazonq/rules/*.md,.clinerules/*.md,.cursor/rules/*.mdc,.junie/guidelines.md,.claude/rules/*.md,.kiro/steering/*.md,.roo/rules/*.md,.windsurf/rules/*.md"

  condition:
    agent_instructions_fetch_run
}

rule agent_instructions_fetch_and_run_hidden: high {
  meta:
    description  = "agent instructions fetch remote code and run it by IP or with a decoded payload"
    path_include = "AGENTS.md,AGENTS.override.md,AGENT.md,CLAUDE.md,CLAUDE.local.md,GEMINI.md,.clinerules,.cursorrules,.goosehints,.roorules,.windsurfrules,.github/copilot-instructions.md,.github/instructions/*.instructions.md,.amazonq/rules/*.md,.clinerules/*.md,.cursor/rules/*.mdc,.junie/guidelines.md,.claude/rules/*.md,.kiro/steering/*.md,.roo/rules/*.md,.windsurf/rules/*.md"

  condition:
    agent_instructions_ip_fetch_run or
    (agent_instructions_fetch_run and agent_instructions_encoded_run)
}
