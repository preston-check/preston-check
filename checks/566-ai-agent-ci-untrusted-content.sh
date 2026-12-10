#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-566
name: AI Agent in CI Reading Untrusted Content
description: Finds GitHub Actions workflows that run an AI coding agent (claude-code-action, Codex, Copilot, Gemini CLI, OpenHands, aider, Cursor, or the same agents invoked from a run step) on a trigger where an outsider controls the input (issue_comment, issues, pull_request_target, pull_request and the review and discussion triggers) while the job holds a secret, a write token or contents write permission, and nothing in the job gates the actor (author_association, an actor comparison, a label gate, a fork check or an environment).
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
frameworks: OWASP-LLM-Top-10:2025:LLM01, OWASP-LLM-Top-10:2025:LLM06, OWASP-CICD:2022:CICD-SEC-4, NIST-SSDF:1.1:PO.5.1, NIST-CSF:2.0:PR.PS-06
cwe: 1427
tags: incident-2026,supply-chain-ci
false_positive_rate: medium
performance_class: fast
origin: Reported in 2026 by the maintainers and researchers who tracked the hackerbot-claw bot (February), which used prompt injection against AI coding agents running in repository CI to turn issue and pull-request text into actions taken with the workflow's credentials; sourced from those write-ups, not independently reproduced.
PRESTON_META

echo "P-566: AI Agent in CI Reading Untrusted Content"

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

# GitHub Actions only. An outsider controls the text an agent reads on these triggers: issue and
# comment bodies, pull-request titles and descriptions, branch names, and (for pull_request_target
# and pull_request) the code itself. A job counts as gated, and is not reported, when its own text
# shows an actor or origin check: author_association, an actor or sender comparison, a label
# gate, a fork check (head.repo.full_name), a collaborator permission lookup, or an environment.
# Whether such a gate is correct is not something a source tree can show.
# Enumerated straight from the repository root's .github with no name-based skip or prune: a
# composite action kept under .github/actions/test/ is still a workflow input, and a scan root
# named vendor, build or dist must not be pruned away.
_SC_WF="$(find "$SRC/.github/workflows" -type f \( -name '*.yml' -o -name '*.yaml' \) -print 2>/dev/null | LC_ALL=C sort)"

IFS= read -r -d '' _SC_AWK <<'AWK' || true
function ind(s,  t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
function reset_file() {
  curfile = FILENAME; section = ""; injobs = 0; onind = -1; cur_trig = ""; trig_out = 0
  wf_write = 0; jind = -1; nj = 0; cur = 0; jcind = -1; prev_defaults = -1; in_body = 0; body_ind = 0; in_if = 0; if_ind = 0
}
function note_trigger(nm) {
  if (nm ~ /^(issue_comment|issues|pull_request_target|pull_request|pull_request_review|pull_request_review_comment|discussion|discussion_comment)$/) trig_out = 1
  cur_trig = nm
}
function fileflush(  i) {
  for (i = 1; i <= nj; i++) {
    if (!jagent[i]) continue
    print curfile ":" jagent[i] ":AGENT_ANY"
    if (trig_out && (jsec[i] || jwrite[i] || wf_write) && !jmit[i]) print curfile ":" jagent[i] ":AGENT"
  }
}
BEGIN {
  AGENT_USES = "uses[\"']?:[ ]*[\"']?[^ ]*(anthropics/claude|openai/codex|github/copilot|google-github-actions/run-gemini-cli|google-gemini/|openhands|all-hands-ai/|aider|cursor/|anysphere/)"
  AGENT_RUN = "@anthropic-ai/claude-code|@openai/codex|@google/gemini-cli|@github/copilot|(^|[^a-z0-9_-])(claude[ ]+(-p|--print)|codex[ ]+exec|gemini[ ]+(-p|--prompt)|aider[ ]+--|opencode[ ]+run|cursor-agent|openhands)([^a-z0-9_]|$)"
  SEC = "secrets[.][a-z_]|secrets[[]|tojson[(]secrets[)]|secrets:[ ]*inherit"
  PERMW = "^[ ]+(actions|attestations|checks|contents|deployments|discussions|id-token|issues|models|packages|pages|pull-requests|repository-projects|security-events|statuses):[ ]*write([ #]|$)|^[ ]+permissions:[ ]*write-all"
  GATE = "author_association|github[.]actor[ ]*(==|!=)|github[.]triggering_actor|sender[.]login[ ]*(==|!=)|labels[.][*][.]name|github[.]event[.]label[.]name|head[.]repo[.]full_name"
  PERMCHK = "getcollaboratorpermissionlevel[ ]*[(]"
  OPEN = "allowed_(bots|non_write_users)[\"']?:[ ]*[\"']?[^ \"'#]"
}
FNR == 1 { if (seen) fileflush(); reset_file(); seen = 1 }
{ sub(/\r$/, ""); cmt = 0 }
/^[ ]*#/ { if (in_body && ind($0) > body_ind) cmt = 1; else { in_body = 0; next } }
/^[ ]*$/ { next }
{
  l = tolower($0); n = ind($0)
  jobhdr = 0; defrun = (prev_defaults >= 0 && n > prev_defaults && $0 !~ /^[ ]*-[ ]/)
  if (in_body && n <= body_ind) in_body = 0
  if (!in_body) in_blk = 0
  # Executable text of this line, for the permission-lookup gate only. Comment forms are removed with a bias
  # toward removing too much: a gate that goes unseen reports a finding, a gate seen inside a comment hides one.
  code = l
  if (in_blk) { if (index(code, "*/")) { sub(/^.*\*\//, "", code); in_blk = 0 } else code = "" }
  gsub(/\/\*([^*]|\*+[^*\/])*\*+\//, "", code)
  if (index(code, "/*")) { sub(/\/\*.*$/, "", code); in_blk = 1 }
  sub(/(^|[^:])\/\/.*$/, "", code); sub(/(^|[ \t;])#.*$/, "", code)
  if (in_if && n <= if_ind) in_if = 0
  ifline = in_if
  if (!in_body && !in_if && $0 ~ /^[ ]*(-[ ]+)?["']?if["']?:/) {
    kc2 = n; t2 = $0
    if (t2 ~ /^[ ]*-[ ]+/) { sub(/^[ ]*-[ ]+/, "", t2); kc2 = length($0) - length(t2) }
    in_if = 1; if_ind = kc2; ifline = 1
  }
  if ($0 ~ /^[A-Za-z"']/) {
    key = l; sub(/:.*/, "", key); gsub(/["' ]/, "", key)
    section = key; injobs = (key == "jobs"); cur = 0; cur_trig = ""
    if (key == "on") {
      onind = -1; v = l; sub(/^["']?on["']?:[ ]*/, "", v); sub(/#.*$/, "", v)
      gsub(/[^a-z0-9_]+/, " ", v); m = split(v, parts, " ")
      for (q = 1; q <= m; q++) note_trigger(parts[q])
      cur_trig = ""
    }
  } else if (section == "on") {
    if (onind < 0) onind = n
    if (n == onind) { k = l; sub(/^[ ]+(-[ ]+)?/, "", k); sub(/[^a-z0-9_].*$/, "", k); note_trigger(k) }
  }
  if (section == "permissions" && l ~ /write/) wf_write = 1
  is_exec = (in_body && !cmt) || l ~ /^[ ]*(-[ ]+)?["']?(run|script|uses)["']?:/
  if (injobs) {
    if (jind < 0 && n > 0) jind = n
    if (n > 0 && n == jind && $0 ~ /^[ ]+[A-Za-z0-9_"'-]+:/) {
      jobhdr = 1; nj++; cur = nj; jagent[nj] = 0; jsec[nj] = 0; jwrite[nj] = 0; jmit[nj] = 0; jcind = -1
    } else if (cur > 0) {
      if (jcind < 0) jcind = n
      if (n == jcind && l ~ /^[ ]+["']?environment["']?:/) jmit[cur] = 1
      if (ifline && l ~ GATE) jmit[cur] = 1
      if (is_exec && code ~ PERMCHK) jmit[cur] = 1
      if (!in_body && l ~ OPEN) jsec[cur] = 1
      if (l ~ PERMW) jwrite[cur] = 1
      t = l; gsub(/secrets[.]github_token/, "", t)
      if (t ~ SEC) jsec[cur] = 1
      if (is_exec && !cmt && !jagent[cur] && (l ~ AGENT_USES || (in_body || l ~ /^[ ]*(-[ ]+)?["']?run["']?:/) && l ~ AGENT_RUN)) jagent[cur] = FNR
    }
  }
  if (!in_body && !jobhdr && !defrun && $0 ~ /^[ ]*(-[ ]+)?["']?(run|script)["']?:/) {
    kc = n; t = $0
    if (t ~ /^[ ]*-[ ]+/) { sub(/^[ ]*-[ ]+/, "", t); kc = length($0) - length(t) }
    in_body = 1; body_ind = kc
  }
  prev_defaults = (!in_body && l ~ /^[ ]*["']?defaults["']?:[ ]*(#.*)?$/ && (n == 0 || n == jcind)) ? n : -1
}
END { if (seen) fileflush() }
AWK

# A failed parse must never read as a clean result: keep the exit status and report it.
_sc_rc=0; _sc_out=""
_sc_wfloc="$(printf '%s\n' "$_SC_WF" | sed 's/$/:1/')"
if [[ -n "$_SC_WF" ]]; then
  _sc_raw="$(printf '%s\n' "$_SC_WF" | tr '\n' '\0' | LC_ALL=C xargs -0 awk "$_SC_AWK" 2>/dev/null)" || _sc_rc=$?
  _sc_out="$(printf '%s\n' "$_sc_raw" | LC_ALL=C sort -u)"
fi

if [[ -z "$_SC_WF" ]]; then
  record "SKIP" "P-566 AI agent on untrusted triggers" "No GitHub Actions workflows found"
elif [[ "$_sc_rc" -ne 0 ]]; then
  record "WARN" "P-566 AI agent on untrusted triggers" "could not parse the GitHub Actions workflows (awk exited $_sc_rc); result unknown, nothing was checked" "$(printf '%s\n' "$_sc_wfloc" | _pq_show)"
else
  _sc_any="$(printf '%s\n' "$_sc_out" | grep -c ':AGENT_ANY$')"
  _sc_hit="$(printf '%s\n' "$_sc_out" | grep ':AGENT$' || true)"
  if [[ "$_sc_any" -eq 0 ]]; then
    record "SKIP" "P-566 AI agent on untrusted triggers" "No AI coding agent runs in a workflow"
  elif [[ -n "$_sc_hit" ]]; then
    n=$(printf '%s\n' "$_sc_hit" | grep -c .)
    record "WARN" "P-566 AI agent on untrusted triggers" "$n job(s) run an AI coding agent on a trigger an outsider controls (issue or comment text, PR title and body, branch name) while holding a secret or a write token, with no actor, label, fork or environment gate; prompt injection becomes an action taken with the workflow's credentials" "$(printf '%s\n' "$_sc_hit" | _pq_show)"
  else
    record "PASS" "P-566 AI agent on untrusted triggers" "$_sc_any AI agent job(s); none runs on an outsider-controlled trigger with a secret or write token and no gate"
  fi
fi
