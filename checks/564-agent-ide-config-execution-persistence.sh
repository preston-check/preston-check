#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-564
name: Agent and IDE Configuration as Execution and Persistence Surface
description: Finds committed configuration that runs commands when a developer opens or trusts the repository, and instruction files an AI coding agent obeys. Claude Code settings with hooks that run commands, VS Code tasks set to run on folder open, dev container lifecycle commands that pipe a download into a shell, and hidden Unicode (zero-width, word-joiner, bidirectional-control and tag characters) in agent rules files such as CLAUDE.md, AGENTS.md, .cursorrules, .cursor/rules, copilot-instructions.md and *.mdc. Hidden Unicode in a rules file is a FAIL; the rest are WARN.
category: code-scan
severity: high
languages: any
min_tier: free
runtime_class: static-grep
evidence_required: false
version: 1.0.0
added_in: 1.9.0
author_name: Preston-Check Maintainers
author_github: prestoncheck
frameworks: OWASP-CICD:2022:CICD-SEC-4, OWASP-LLM-Top-10:2025:LLM01, NIST-SSDF:1.1:PO.5.2, NIST-CSF:2.0:PR.PS-01, ISO-27001:2022:8.9, CIS-v8:2.5
cwe: 94
tags: incident-2026,supply-chain-ci
false_positive_rate: low
performance_class: fast
origin: Reported in 2026 vendor and researcher write-ups: the ChainDrop worm (August) persisted by writing hooks and tasks into developer tooling, and the TrapDoor campaign (May) targeted crypto developers through the tooling around the repository; not independently reproduced here.
PRESTON_META

echo "P-564: Agent and IDE Configuration as Execution and Persistence Surface"

# --- scan-common:begin (byte-identical in every incident-family check; the family test enforces it)
SRC="${SOURCE_DIR:-.}"; SRC="${SRC%/}"; [[ -n "$SRC" ]] || SRC=/
_PQ_SKIP='(^|/)(tests?|__tests__|specs?|e2e|mocks?|examples?)/|\.(test|spec)\.[A-Za-z]+$|_test\.(go|py|rs)$|(^|/)test_[^/]*\.py$|(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock|poetry\.lock)$|\.(min\.js|map)$'
_PQ_XD=(--exclude-dir=node_modules --exclude-dir=.git --exclude-dir=vendor --exclude-dir=dist --exclude-dir=build --exclude-dir=target --exclude-dir=.venv --exclude-dir=venv --exclude-dir=third_party --exclude-dir=__pycache__ --exclude-dir=.next --exclude-dir=coverage)
_PQ_CODE=(--include='*.ts' --include='*.tsx' --include='*.js' --include='*.jsx' --include='*.mjs' --include='*.cjs' --include='*.java' --include='*.kt' --include='*.kts' --include='*.scala' --include='*.groovy' --include='*.py' --include='*.go' --include='*.rs' --include='*.rb' --include='*.php' --include='*.cs' --include='*.swift' --include='*.m' --include='*.c' --include='*.cc' --include='*.cpp' --include='*.h' --include='*.hpp' --include='*.sol' --include='*.vy' --include='*.move' --include='*.dart' --include='*.sh')
_PQ_CONF=(--include='*.conf' --include='*.cfg' --include='*.cnf' --include='*.ini' --include='*.yml' --include='*.yaml' --include='*.json' --include='*.toml' --include='*.properties' --include='*.tf' --include='*.tfvars' --include='*.hcl' --include='*.service' --include='*.sh' --include='*.sql' --include='*.j2' --include='*.template' --include='Dockerfile' --include='Makefile' --include='Caddyfile' --include='sshd_config' --include='ssh_config')
_PQ_DEPS=(--include='package.json' --include='go.mod' --include='Cargo.toml' --include='requirements*.txt' --include='pyproject.toml' --include='Pipfile' --include='pom.xml' --include='build.gradle' --include='build.gradle.kts' --include='Gemfile' --include='composer.json' --include='*.csproj' --include='Package.swift' --include='*.podspec')
_PQ_DOCS=(--include='*.md' --include='*.markdown' --include='*.rst' --include='*.txt' --include='*.adoc')
# BSD grep is single-threaded and its cost grows with the number of alternatives, so list the
# candidate files once and fan the grep out across cores. Falls back to one job if xargs has no -P.
_PQ_JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
[[ "$_PQ_JOBS" -gt 8 ]] 2>/dev/null && _PQ_JOBS=8
[[ "$_PQ_JOBS" -ge 1 ]] 2>/dev/null || _PQ_JOBS=1
printf 'x\0' | xargs -0 -P 2 -n 1 true >/dev/null 2>&1 || _PQ_JOBS=1
# --line-buffered: the parallel greps share one pipe, and a write larger than PIPE_BUF is not atomic, so a
# batch of long paths spliced together (corrupt names, silently lost files) when output was block-buffered.
# -mindepth 1: the scan root itself is never tested against the prune list (a root named vendor or build).
_pq_files() {
  local ci="" a first=1
  [[ "${1:-}" == "-i" ]] && { ci="-i"; shift; }
  local pattern="$1"; shift
  local -a prune=() names=()
  for a in "${_PQ_XD[@]}"; do prune+=(-name "${a#--exclude-dir=}" -prune -o); done
  for a in "$@"; do
    [[ "$first" -eq 1 ]] || names+=(-o)
    names+=(-name "${a#--include=}"); first=0
  done
  find "$SRC" -mindepth 1 "${prune[@]}" -type f \( "${names[@]}" \) -print 2>/dev/null \
    | SKIP="$_PQ_SKIP" PFX="$SRC/" awk '{ r = $0; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1); if (r !~ ENVIRON["SKIP"]) print }' \
    | tr '\n' '\0' \
    | xargs -0 -P "$_PQ_JOBS" -n 40 grep -lIE --line-buffered $ci -e "$pattern" 2>/dev/null \
    | LC_ALL=C sort
}
_pq_scan() {
  local ci="" files
  [[ "${1:-}" == "-i" ]] && { ci="-i"; shift; }
  local pattern="$1"; shift
  files="$(_pq_files $ci "$pattern" "$@")"
  [[ -n "$files" ]] || return 0
  printf '%s\n' "$files" | tr '\n' '\0' | xargs -0 grep -HnIE $ci -e "$pattern" 2>/dev/null
}
# A matched source line can carry a credential (a literal key, a -storepass flag, a one-line JWK).
# Heuristic masking of such lines has bypasses (every fix invited the next), so findings carry
# locations only: file:line, never any text from the scanned files. Every findings argument goes
# through _pq_show; tests/lib/test_pqc_checks.sh fails if one bypasses it or if a planted secret
# reaches any output.
_pq_show() {
  cut -d: -f1,2 | awk '!seen[$0]++' | head -10
}
# --- scan-common:end

# Committed configuration is trusted by whoever opens the repository: a Claude Code hook, a
# folderOpen task or a dev container lifecycle command runs with the developer's own credentials.
# Hidden Unicode in an agent rules file is a prompt injection the reviewer cannot see.
_SC_NOCOMMENT='^[^:]+:[0-9]+:[[:space:]]*(//|#|\*|/\*)'
_SC_CURLSH='(curl|wget)[^|]*[|][[:space:]]*(sudo[[:space:]]+(-[A-Za-z]+[[:space:]]+)*)?(ba|z|da)?sh([^A-Za-z0-9_]|$)|(ba|z|da)?sh[[:space:]]+(-c[[:space:]]+)?[^[:alnum:][:space:]]?[$(<]+[[:space:]]*(curl|wget)|(source|eval|[.])[[:space:]]+[^[:alnum:][:space:]]?[$(<]+[[:space:]]*(curl|wget)'

# --- 1. Claude Code settings with command hooks ------------------------------------------------
_sc_settings="$(_pq_files '.' --include='settings*.json' | grep -E '/\.claude/[^/]*$' || true)"
if [[ -z "$_sc_settings" ]]; then
  record "SKIP" "P-564 Agent hooks in committed settings" "No .claude settings file found"
else
  _sc_hk=""
  while IFS= read -r _sc_f; do
    [[ -n "$_sc_f" ]] || continue
    if grep -qE '"command"[[:space:]]*:' "$_sc_f" 2>/dev/null; then
      _sc_hk="$_sc_hk$(grep -nE '"hooks"[[:space:]]*:' "$_sc_f" 2>/dev/null | cut -d: -f1 | head -1 | F="$_sc_f" awk '{ print ENVIRON["F"] ":" $1 }')"$'\n'
    fi
  done <<< "$_sc_settings"
  _sc_hk="$(printf '%s' "$_sc_hk" | grep . || true)"
  if [[ -n "$_sc_hk" ]]; then
    n=$(printf '%s\n' "$_sc_hk" | grep -c .)
    record "WARN" "P-564 Agent hooks in committed settings" "$n committed Claude Code settings file(s) define hooks that run commands; they execute on the developer's machine when the repository is opened and trusted" "$(printf '%s\n' "$_sc_hk" | _pq_show)"
  else
    record "PASS" "P-564 Agent hooks in committed settings" "Committed Claude Code settings define no command hooks"
  fi
fi

# --- 2. VS Code tasks that run when the folder opens -------------------------------------------
_sc_tasks="$(_pq_files '.' --include='tasks.json' | grep -E '/\.vscode/[^/]*$' || true)"
if [[ -z "$_sc_tasks" ]]; then
  record "SKIP" "P-564 IDE tasks that auto-run" "No .vscode/tasks.json found"
else
  _sc_fo="$(printf '%s\n' "$_sc_tasks" | tr '\n' '\0' | xargs -0 grep -HnIE '"runOn"[[:space:]]*:[[:space:]]*"folderOpen"' 2>/dev/null | grep -vE "$_SC_NOCOMMENT" || true)"
  if [[ -n "$_sc_fo" ]]; then
    n=$(printf '%s\n' "$_sc_fo" | grep -c .)
    record "WARN" "P-564 IDE tasks that auto-run" "$n VS Code task(s) run on folder open (runOptions.runOn folderOpen); the command runs as soon as the developer trusts the workspace" "$(printf '%s\n' "$_sc_fo" | _pq_show)"
  else
    record "PASS" "P-564 IDE tasks that auto-run" "No VS Code task runs on folder open"
  fi
fi

# --- 3. Dev container lifecycle commands that pipe a download into a shell ---------------------
_sc_dc="$(_pq_files '.' --include='devcontainer.json' --include='.devcontainer.json')"
if [[ -z "$_sc_dc" ]]; then
  record "SKIP" "P-564 Dev container lifecycle commands" "No devcontainer.json found"
else
  _sc_dch=""
  while IFS= read -r _sc_f; do
    [[ -n "$_sc_f" ]] || continue
    grep -qE '(postCreate|postStart|postAttach|onCreate|updateContent|initialize)Command' "$_sc_f" 2>/dev/null || continue
    _sc_dch="$_sc_dch$(grep -nIE "$_SC_CURLSH" "$_sc_f" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*(//|/\*|\*)' | cut -d: -f1 | head -3 | F="$_sc_f" awk '{ print ENVIRON["F"] ":" $1 }')"$'\n'
  done <<< "$_sc_dc"
  _sc_dch="$(printf '%s' "$_sc_dch" | grep . || true)"
  if [[ -n "$_sc_dch" ]]; then
    n=$(printf '%s\n' "$_sc_dch" | grep -c .)
    record "WARN" "P-564 Dev container lifecycle commands" "$n dev container line(s) pipe a download into a shell in a lifecycle command; it runs unreviewed code every time the container is created or started" "$(printf '%s\n' "$_sc_dch" | _pq_show)"
  else
    record "PASS" "P-564 Dev container lifecycle commands" "No dev container lifecycle command pipes a download into a shell"
  fi
fi

# --- 4. Hidden Unicode in agent rules files ----------------------------------------------------
# Matched on UTF-8 byte sequences under LC_ALL=C (BSD grep rejects high-byte ranges, so every
# sequence is spelled out): U+200B, U+2060, U+202A-202E, U+2066-2069, U+FEFF, and tag characters
# U+E0000-E007F (prefixes f3 a0 80 and f3 a0 81). U+200C and U+200D are legitimate inside emoji
# sequences and Persian or Indic text, so they count only after an ASCII character or next to
# another zero-width character. A byte order mark on the first line is ignored.
_sc_hid_re=""
for _sc_seq in '\xe2\x80\x8b' '\xe2\x81\xa0' '\xe2\x80\xaa' '\xe2\x80\xab' '\xe2\x80\xac' '\xe2\x80\xad' '\xe2\x80\xae' \
  '\xe2\x81\xa6' '\xe2\x81\xa7' '\xe2\x81\xa8' '\xe2\x81\xa9' '\xef\xbb\xbf' '\xf3\xa0\x80' '\xf3\xa0\x81'; do
  _sc_hid_re="$_sc_hid_re${_sc_hid_re:+|}$(printf '%b' "$_sc_seq")"
done
_sc_zwnj="$(printf '\xe2\x80\x8c')"; _sc_zwj="$(printf '\xe2\x80\x8d')"
_sc_hid_re="$_sc_hid_re|(^|[[:print:][:space:]])($_sc_zwnj|$_sc_zwj)|($_sc_zwnj|$_sc_zwj)($_sc_zwnj|$_sc_zwj)"
_sc_prune=(); for _sc_a in "${_PQ_XD[@]}"; do _sc_prune+=(-name "${_sc_a#--exclude-dir=}" -prune -o); done
_sc_rules="$(find "$SRC" -mindepth 1 "${_sc_prune[@]}" -type f \( -name .cursorrules -o -name .windsurfrules -o -name .clinerules -o -name CLAUDE.md -o -name AGENTS.md -o -name GEMINI.md \
  -o -name copilot-instructions.md -o -name '*.mdc' -o -path '*/.cursor/rules/*' -o -path '*/.clinerules/*' -o -path '*/.github/instructions/*' \
  -o -path '*/.claude/commands/*' -o -path '*/.claude/agents/*' -o -path '*/.claude/skills/*' \) -print 2>/dev/null \
  | PFX="$SRC/" awk '{ r = $0; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1); if (r !~ /(^|\/)(tests?|__tests__|specs?|e2e|mocks?|examples?)\//) print }' \
  | LC_ALL=C sort)"
if [[ -z "$_sc_rules" ]]; then
  record "SKIP" "P-564 Hidden Unicode in agent rules" "No agent rules or instruction file found"
else
  _sc_uh=""
  while IFS= read -r _sc_f; do
    [[ -n "$_sc_f" ]] || continue
    _sc_uh="$_sc_uh$(LC_ALL=C sed $'1s/^\xef\xbb\xbf//' "$_sc_f" 2>/dev/null | LC_ALL=C grep -nE "$_sc_hid_re" 2>/dev/null | cut -d: -f1 | head -3 | F="$_sc_f" awk '{ print ENVIRON["F"] ":" $1 }')"$'\n'
  done <<< "$_sc_rules"
  _sc_uh="$(printf '%s' "$_sc_uh" | grep . || true)"
  if [[ -n "$_sc_uh" ]]; then
    n=$(printf '%s\n' "$_sc_uh" | grep -c .)
    record "FAIL" "P-564 Hidden Unicode in agent rules" "$n line(s) in agent rules or instruction files contain invisible characters (zero-width, word joiner, bidirectional control or tag characters); an AI agent reads them, a reviewer does not" "$(printf '%s\n' "$_sc_uh" | _pq_show)"
  else
    record "PASS" "P-564 Hidden Unicode in agent rules" "No hidden Unicode in agent rules or instruction files"
  fi
fi
