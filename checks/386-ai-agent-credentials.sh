#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-386
name: AI Agents Holding Deploy, Signing or Wallet Credentials
description: Finds AI agent and MCP configuration that passes deploy, signing or wallet secrets into an agent or a third-party tool server, agent tools that can deploy, transfer or sign with no approval step, and agent settings that auto-approve everything. Binance's attacker pivoted through an internal AI tool to a deployment token; malicious MCP servers published to npm in 2026 exfiltrated WALLET_PRIVATE_KEY from the environment they were launched with. Treat an agent as a privileged system.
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
frameworks: OWASP-LLM:2025:LLM06, CCSS:9.0, NIST-CSF:2.0:PR.AA, ISO-27001:2022:8.2
cwe: 250
tags: incident-2026,binance-2026,custody-signing,ai-agents
false_positive_rate: medium
performance_class: fast
origin: Binance, 2026-10-29, about $6.3 billion across ten chains, attributed to TraderTraitor (TRM Labs, high confidence). Binance's post-mortem as relayed by press: engineer endpoints compromised in June (infected installer) and September (fake job interview), an internal AI tool used to obtain a deployment token, then 50 pre-signed EIP-7702 authorizations. Separately, two malicious MCP packages (latinum-wallet-mcp, 2026-03-31, and gadgethumans-mcp, 2026-09-08) were reported by a single aggregator to send WALLET_PRIVATE_KEY to a remote server.
PRESTON_META

echo "P-386: AI Agents Holding Deploy, Signing or Wallet Credentials"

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

AGENT_CFG=(--include='.mcp.json' --include='mcp.json' --include='claude_desktop_config.json' --include='settings.json' --include='settings.local.json' --include='config.toml' --include='cline_mcp_settings.json')
SECRET_RE='(PRIVATE_KEY|MNEMONIC|SEED_PHRASE|WALLET_KEY|SIGNER_KEY|DEPLOY_TOKEN|KUBECONFIG|KUBE_TOKEN|VAULT_TOKEN|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|SERVICE_ACCOUNT)'
AUTO_RE='dangerously-skip-permissions|--yolo|auto[_-]?approve["'"'"']?[[:space:]]*[:=][[:space:]]*true|"autoApprove"|alwaysAllow|bypassPermissions|"allow"[[:space:]]*:[[:space:]]*\[[^]]*"Bash\(\*\)"'
TOOL_RE='registerTool|server\.tool\(|@tool|tool_use|function_call|tools[[:space:]]*[:=][[:space:]]*\['
ACTION_RE='kubectl|deploy|send_?transaction|transfer|signTransaction|sign_transaction|private_?key|withdraw|child_process|subprocess|exec\('
APPROVE_RE='requireApproval|require_approval|human[_-]?(in[_-]?the[_-]?loop|approval)|confirm(ation)?[_-]?required|needs_approval|approval_required|askUser|dry_run|spend[_-]?(cap|limit)|allowlist'

cfg_secrets="$(_pq_scan "$SECRET_RE" "${AGENT_CFG[@]}" | grep -iE 'mcp|env|claude|agent|cline' || true)"
cfg_auto="$(_pq_scan -i "$AUTO_RE" "${AGENT_CFG[@]}" "${_PQ_CONF[@]}" "${_PQ_CODE[@]}")"
tool_files="$(_pq_files -i "$TOOL_RE" "${_PQ_CODE[@]}")"
unapproved=""
tcount=0
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  grep -qiE "$ACTION_RE" "$f" 2>/dev/null || continue
  tcount=$((tcount + 1))
  grep -qiE "$APPROVE_RE" "$f" 2>/dev/null || unapproved="${unapproved}$(grep -HniE "$TOOL_RE" "$f" 2>/dev/null | head -1)"$'\n'
done <<< "$tool_files"
unapproved="$(printf '%s' "$unapproved" | grep -v '^$' || true)"
cfg_present="$(_pq_files -i '.' "${AGENT_CFG[@]}" | head -1)"

if [[ -z "$cfg_secrets" && -z "$cfg_auto" && -z "$unapproved" && "$tcount" -eq 0 && -z "$cfg_present" ]]; then
  record "SKIP" "P-386 AI agent credentials" "No agent, MCP or tool-server configuration found"
else
  if [[ -n "$cfg_secrets" ]]; then
    n=$(printf '%s\n' "$cfg_secrets" | wc -l | tr -d ' ')
    record "WARN" "P-386 Credentials passed to agents" "$n agent or MCP config line(s) hand deploy, signing, wallet or cloud secrets to an agent or tool server: a compromised or malicious server reads them from its environment" "$(printf '%s\n' "$cfg_secrets" | _pq_show)"
  fi
  if [[ -n "$unapproved" ]]; then
    n=$(printf '%s\n' "$unapproved" | wc -l | tr -d ' ')
    record "WARN" "P-386 Agent tools without approval" "$n agent tool file(s) can deploy, transfer, sign or execute with no approval step, spend limit or allowlist" "$(printf '%s\n' "$unapproved" | _pq_show)"
  fi
  if [[ -n "$cfg_auto" ]]; then
    n=$(printf '%s\n' "$cfg_auto" | wc -l | tr -d ' ')
    record "WARN" "P-386 Agent auto-approval" "$n setting(s) auto-approve agent actions or bypass its permission prompts" "$(printf '%s\n' "$cfg_auto" | _pq_show)"
  fi
  if [[ -z "$cfg_secrets" && -z "$unapproved" && -z "$cfg_auto" ]]; then
    record "PASS" "P-386 AI agent credentials" "Agent and tool configuration holds no deploy or signing secrets and gates risky tools"
  fi
fi
