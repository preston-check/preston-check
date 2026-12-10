#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-560
name: Poisoned Pipeline Execution in Privileged Workflows
description: Finds GitHub Actions workflows triggered by pull_request_target or workflow_run that check out or run untrusted pull-request code (head.sha, head.ref, github.head_ref, refs/pull/), and workflows that interpolate attacker-controlled expressions (head_ref, PR title and body, comment bodies, commit messages) into run or script bodies. Escalates to FAIL when a pull_request_target job checks out the fork head and the same job has secrets or a write token.
category: code-scan
severity: critical
languages: any
min_tier: free
runtime_class: static-grep
evidence_required: false
version: 1.0.0
added_in: 1.9.0
author_name: Preston-Check Maintainers
author_github: prestoncheck
frameworks: OWASP-CICD:2022:CICD-SEC-4, NIST-SSDF:1.1:PO.5.1, NIST-CSF:2.0:PR.PS-06, SOC2:TSC-2017:CC8.1, ISO-27001:2022:8.31
cwe: 94
tags: incident-2026,supply-chain-ci
false_positive_rate: low
performance_class: fast
origin: Reported 2026 incidents (AsyncAPI in July, TanStack and Grafana in May, Trivy and the TeamPCP campaign in March, the hackerbot-claw bot in February) began with a pull_request_target or workflow_run workflow that ran attacker-controlled code or interpolated attacker-controlled text with the repository's token and secrets in scope; sourced from vendor and maintainer write-ups, not independently reproduced.
PRESTON_META

echo "P-560: Poisoned Pipeline Execution in Privileged Workflows"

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

# GitHub Actions only (.github/workflows and composite actions under .github/actions). Other CI
# systems are out of scope. A job is judged by its own text: a secret or write permission in a
# different job does not count, and a workflow-level write permission counts for every job.
# Enumerated straight from the repository root's .github with no name-based skip or prune: a
# composite action kept under .github/actions/test/ is still a workflow input, and a scan root
# named vendor, build or dist must not be pruned away.
_SC_WF="$(find "$SRC/.github/workflows" "$SRC/.github/actions" -type f \( -name '*.yml' -o -name '*.yaml' \) -print 2>/dev/null | LC_ALL=C sort)"

IFS= read -r -d '' _SC_AWK <<'AWK' || true
function ind(s,  t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
function reset_file() {
  curfile = FILENAME; section = ""; injobs = 0; prt = 0; wr = 0; wf_write = 0
  jind = -1; nj = 0; cur = 0; jcind = -1; prev_defaults = -1; in_body = 0; body_ind = 0
}
function fileflush(  i, tag) {
  if (!(prt || wr)) return
  print curfile ":1:PRIV"
  for (i = 1; i <= nj; i++) {
    if (jco[i] == "") continue
    tag = "WARN_CO"
    if (prt && (jsec[i] || jwrite[i] || wf_write) && !jenv[i]) tag = "FAIL_CO"
    print curfile ":" jco[i] ":" tag
  }
}
BEGIN {
  TRIG_PRT = "(^|[^a-z0-9_])pull_request_target([^a-z0-9_]|$)"
  TRIG_WR = "(^|[^a-z0-9_])workflow_run([^a-z0-9_]|$)"
  UNTR = "github[.]head_ref|github[.]event[.]pull_request[.]head[.]|github[.]event[.]pull_request[.]merge_commit_sha|github[.]event[.]workflow_run[.](head_|pull_requests)|refs/pull/"
  COREF = "^[ ]*(-[ ]+)?(ref|repository):.*(" UNTR ")"
  COGIT = "gh[ ]+pr[ ]+checkout|git[ ]+(checkout|fetch|pull|merge|switch)[^#]*(" UNTR ")"
  EXPR = "github[.]head_ref|github[.]event[.]pull_request[.](title|body|head[.]ref|head[.]label|head[.]repo[.](full_name|description|homepage|default_branch))|github[.]event[.](comment[.]body|review[.]body|review_comment[.]body|issue[.](title|body)|discussion[.](title|body)|head_commit[.](message|author[.](name|email))|commits[[]|pages[[]|workflow_run[.](head_branch|display_title|head_commit[.](message|author[.](name|email))|head_repository[.]full_name))"
  INJ = "[$][{][{][^}]*(" EXPR ")"
  SEC = "secrets[.][a-z_]|secrets[[]|tojson[(]secrets[)]|secrets:[ ]*inherit"
  PERMW = "^[ ]+(actions|attestations|checks|contents|deployments|discussions|id-token|issues|models|packages|pages|pull-requests|repository-projects|security-events|statuses):[ ]*write([ #]|$)|^[ ]+permissions:[ ]*write-all"
}
FNR == 1 { if (seen) fileflush(); reset_file(); seen = 1 }
{ sub(/\r$/, ""); cmt = 0 }
/^[ ]*#/ { if (in_body && ind($0) > body_ind) cmt = 1; else { in_body = 0; next } }
/^[ ]*$/ { next }
{
  l = tolower($0); n = ind($0)
  jobhdr = 0; defrun = (prev_defaults >= 0 && n > prev_defaults && $0 !~ /^[ ]*-[ ]/)
  if (in_body && n <= body_ind) in_body = 0
  if ($0 ~ /^[A-Za-z"']/) {
    key = l; sub(/:.*/, "", key); gsub(/["' ]/, "", key)
    section = key; injobs = (key == "jobs"); cur = 0
  }
  if (section == "on") {
    if (l ~ TRIG_PRT) prt = 1
    if (l ~ TRIG_WR) wr = 1
  }
  if (section == "permissions" && l ~ /write/) wf_write = 1
  if (injobs) {
    if (jind < 0 && n > 0) jind = n
    if (n > 0 && n == jind && $0 ~ /^[ ]+[A-Za-z0-9_"'-]+:/) {
      jobhdr = 1; nj++; cur = nj; jco[nj] = ""; jsec[nj] = 0; jwrite[nj] = 0; jenv[nj] = 0; jcind = -1
    } else if (cur > 0) {
      if (jcind < 0) jcind = n
      if (n == jcind && l ~ /^[ ]+environment:/) jenv[cur] = 1
      if (l ~ PERMW) jwrite[cur] = 1
      t = l; gsub(/secrets[.]github_token/, "", t)
      if (t ~ SEC) jsec[cur] = 1
      if (jco[cur] == "" && !cmt && (l ~ COREF || l ~ COGIT)) jco[cur] = FNR
    }
  }
  if (in_body) {
    if (l ~ INJ) print curfile ":" FNR ":INJ"
  } else if (!jobhdr && !defrun && $0 ~ /^[ ]*(-[ ]+)?["']?(run|script)["']?:/) {
    kc = n; t = $0
    if (t ~ /^[ ]*-[ ]+/) { sub(/^[ ]*-[ ]+/, "", t); kc = length($0) - length(t) }
    v = tolower(t); sub(/^["']?(run|script)["']?:[ ]*/, "", v)
    in_body = 1; body_ind = kc
    if (v != "" && v !~ /^[|>][-+0-9]*[ ]*(#.*)?$/ && v ~ INJ) print curfile ":" FNR ":INJ"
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
  record "SKIP" "P-560 Untrusted checkout in privileged workflow" "No GitHub Actions workflows found"
  record "SKIP" "P-560 Untrusted expression in run step" "No GitHub Actions workflows found"
elif [[ "$_sc_rc" -ne 0 ]]; then
  record "WARN" "P-560 Untrusted checkout in privileged workflow" "could not parse the GitHub Actions workflows (awk exited $_sc_rc); result unknown, nothing was checked" "$(printf '%s\n' "$_sc_wfloc" | _pq_show)"
  record "WARN" "P-560 Untrusted expression in run step" "could not parse the GitHub Actions workflows (awk exited $_sc_rc); result unknown, nothing was checked" "$(printf '%s\n' "$_sc_wfloc" | _pq_show)"
else
  _sc_priv="$(printf '%s\n' "$_sc_out" | grep -c ':PRIV$')"
  _sc_fail="$(printf '%s\n' "$_sc_out" | grep ':FAIL_CO$' || true)"
  _sc_warn="$(printf '%s\n' "$_sc_out" | grep ':WARN_CO$' || true)"
  _sc_inj="$(printf '%s\n' "$_sc_out" | grep ':INJ$' || true)"

  if [[ "$_sc_priv" -eq 0 ]]; then
    record "SKIP" "P-560 Untrusted checkout in privileged workflow" "No pull_request_target or workflow_run workflow found"
  elif [[ -z "$_sc_fail" && -z "$_sc_warn" ]]; then
    record "PASS" "P-560 Untrusted checkout in privileged workflow" "$_sc_priv privileged workflow(s); none checks out or runs pull-request head code"
  else
    if [[ -n "$_sc_fail" ]]; then
      n=$(printf '%s\n' "$_sc_fail" | grep -c .)
      record "FAIL" "P-560 Untrusted checkout in privileged workflow" "$n pull_request_target job(s) check out pull-request head code while the same job holds secrets or a write token (pwn request: fork code runs with the base repository's credentials)" "$(printf '%s\n' "$_sc_fail" | _pq_show)"
    fi
    if [[ -n "$_sc_warn" ]]; then
      n=$(printf '%s\n' "$_sc_warn" | grep -c .)
      record "WARN" "P-560 Untrusted checkout in privileged workflow" "$n privileged-trigger job(s) check out or fetch pull-request head code; verify no secret or write token reaches that job" "$(printf '%s\n' "$_sc_warn" | _pq_show)"
    fi
  fi

  if [[ -z "$_sc_inj" ]]; then
    record "PASS" "P-560 Untrusted expression in run step" "No attacker-controlled expression is interpolated into a run or script body"
  else
    n=$(printf '%s\n' "$_sc_inj" | grep -c .)
    record "WARN" "P-560 Untrusted expression in run step" "$n run or script line(s) interpolate attacker-controlled text (head_ref, PR title or body, comment body, commit message) straight into a shell or script; pass it through env: instead" "$(printf '%s\n' "$_sc_inj" | _pq_show)"
  fi
fi
