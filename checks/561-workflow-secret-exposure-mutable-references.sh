#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-561
name: Workflow Secret Exposure and Mutable Action References
description: Finds GitHub Actions references to third-party actions and reusable workflows by tag or branch instead of a 40-character commit SHA, toJSON(secrets) which hands every repository secret to one step, secrets inherit into reusable workflows from other repositories, and workflows with no permissions block or permissions write-all. First-party actions under the actions and github owners are not counted as mutable references.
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
frameworks: OWASP-CICD:2022:CICD-SEC-3, OWASP-CICD:2022:CICD-SEC-6, NIST-SSDF:1.1:PW.4.1, NIST-CSF:2.0:GV.SC, ISO-27001:2022:5.21, CIS-v8:16.5
cwe: 829
tags: incident-2026,supply-chain-ci
false_positive_rate: medium
performance_class: fast
origin: Reported 2026 incidents followed the earlier tj-actions compromise pattern: in March 2026 the Trivy action tags were force-pushed to malicious commits, and a November 2026 stealer family (reported under the name wfx) exfiltrated secrets through toJSON(secrets); sourced from vendor write-ups, not independently reproduced.
PRESTON_META

echo "P-561: Workflow Secret Exposure and Mutable Action References"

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

# GitHub Actions only (.github/workflows and composite actions under .github/actions).
# Scope decision, applied uniformly: references owned by the first-party "actions" and "github"
# organisations are not counted as mutable (GitHub controls them and tag-pinning them is the
# vendor's own default); every other owner must be pinned to a 40-hex commit SHA. Local
# (./) and docker:// references are out of scope here.
# Enumerated straight from the repository root's .github with no name-based skip or prune: a
# composite action kept under .github/actions/test/ is still a workflow input, and a scan root
# named vendor, build or dist must not be pruned away.
_SC_WF="$(find "$SRC/.github/workflows" "$SRC/.github/actions" -type f \( -name '*.yml' -o -name '*.yaml' \) -print 2>/dev/null | LC_ALL=C sort)"

IFS= read -r -d '' _SC_AWK <<'AWK' || true
function ind(s,  t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
function reset_file() {
  curfile = FILENAME; section = ""; injobs = 0; hasjobs = 0; wf_perm = 0; wf_writeall = 0
  jind = -1; nj = 0; cur = 0; jcind = -1; prev_defaults = -1; in_body = 0; body_ind = 0
}
function fileflush(  i) {
  if (!hasjobs) return
  for (i = 1; i <= nj; i++) {
    if (jreuse[i] && jinh[i]) print curfile ":" jinh[i] ":INH"
    if (!wf_perm && !jperm[i]) print curfile ":" jline[i] ":NOPERM"
    if (jwa[i]) print curfile ":" jwa[i] ":WRITEALL"
  }
  if (wf_writeall) print curfile ":" wf_writeall ":WRITEALL"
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
    if (injobs) hasjobs = 1
    if (key == "permissions") {
      wf_perm = 1
      if (l ~ /^permissions:[ ]*write-all/) wf_writeall = FNR
    }
  }
  if (injobs) {
    if (jind < 0 && n > 0) jind = n
    if (n > 0 && n == jind && $0 ~ /^[ ]+[A-Za-z0-9_"'-]+:/) {
      jobhdr = 1; nj++; cur = nj; jline[nj] = FNR; jperm[nj] = 0; jwa[nj] = 0; jreuse[nj] = 0; jinh[nj] = 0; jcind = -1
    } else if (cur > 0) {
      if (jcind < 0) jcind = n
      if (n == jcind && !in_body) {
        if (l ~ /^[ ]+permissions:/) jperm[cur] = 1
        if (l ~ /^[ ]+permissions:[ ]*write-all/) jwa[cur] = FNR
        if (l ~ /^[ ]+["']?uses["']?:/ && l !~ /^[ ]+["']?uses["']?:[ ]*["']?[.]\//) jreuse[cur] = 1
        if (l ~ /^[ ]+secrets:[ ]*inherit/) jinh[cur] = FNR
      }
    }
  }
  if (l ~ /tojson[(][ ]*secrets[ ]*[)]/) print curfile ":" FNR ":TOJSON"
  if (in_body) next
  if (!jobhdr && !defrun && $0 ~ /^[ ]*(-[ ]+)?["']?(run|script)["']?:/) {
    kc = n; t = $0
    if (t ~ /^[ ]*-[ ]+/) { sub(/^[ ]*-[ ]+/, "", t); kc = length($0) - length(t) }
    in_body = 1; body_ind = kc
    next
  }
  if (l ~ /^[ ]*(-[ ]+)?["']?uses["']?:[ ]*/) {
    v = l; sub(/^[ ]*(-[ ]+)?["']?uses["']?:[ ]*["']?/, "", v); sub(/["' #].*$/, "", v)
    if (v !~ /^[.]\// && v !~ /^docker:/ && index(v, "@") > 0) {
      at = index(v, "@"); nm = substr(v, 1, at - 1); rf = substr(v, at + 1)
      ow = nm; sub(/\/.*$/, "", ow)
      if (ow == "actions" || ow == "github") print curfile ":" FNR ":FP"
      else if (length(rf) == 40 && rf ~ /^[0-9a-f]+$/) print curfile ":" FNR ":PIN"
      else print curfile ":" FNR ":MUT"
    }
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
  record "SKIP" "P-561 Mutable action references" "No GitHub Actions workflows found"
  record "SKIP" "P-561 Workflow secret exposure" "No GitHub Actions workflows found"
  record "SKIP" "P-561 Workflow token permissions" "No GitHub Actions workflows found"
elif [[ "$_sc_rc" -ne 0 ]]; then
  record "WARN" "P-561 Mutable action references" "could not parse the GitHub Actions workflows (awk exited $_sc_rc); result unknown, nothing was checked" "$(printf '%s\n' "$_sc_wfloc" | _pq_show)"
  record "WARN" "P-561 Workflow secret exposure" "could not parse the GitHub Actions workflows (awk exited $_sc_rc); result unknown, nothing was checked" "$(printf '%s\n' "$_sc_wfloc" | _pq_show)"
  record "WARN" "P-561 Workflow token permissions" "could not parse the GitHub Actions workflows (awk exited $_sc_rc); result unknown, nothing was checked" "$(printf '%s\n' "$_sc_wfloc" | _pq_show)"
else
  _sc_mut="$(printf '%s\n' "$_sc_out" | grep ':MUT$' || true)"
  _sc_pin="$(printf '%s\n' "$_sc_out" | grep -c ':PIN$')"
  _sc_fp="$(printf '%s\n' "$_sc_out" | grep -c ':FP$')"
  _sc_sec="$(printf '%s\n' "$_sc_out" | grep -E ':(TOJSON|INH)$' || true)"
  _sc_perm="$(printf '%s\n' "$_sc_out" | grep -E ':(NOPERM|WRITEALL)$' || true)"

  if [[ -n "$_sc_mut" ]]; then
    n=$(printf '%s\n' "$_sc_mut" | grep -c .)
    record "WARN" "P-561 Mutable action references" "$n third-party action or reusable-workflow reference(s) use a tag or branch, not a 40-character commit SHA; a force-pushed tag runs attacker code with your secrets ($_sc_pin pinned, $_sc_fp first-party not counted)" "$(printf '%s\n' "$_sc_mut" | _pq_show)"
  else
    record "PASS" "P-561 Mutable action references" "No mutable third-party action reference ($_sc_pin pinned to a commit SHA, $_sc_fp first-party not counted)"
  fi

  if [[ -n "$_sc_sec" ]]; then
    n=$(printf '%s\n' "$_sc_sec" | grep -c .)
    record "WARN" "P-561 Workflow secret exposure" "$n place(s) hand every secret to a step (toJSON(secrets)) or inherit all secrets into a reusable workflow from another repository" "$(printf '%s\n' "$_sc_sec" | _pq_show)"
  else
    record "PASS" "P-561 Workflow secret exposure" "No toJSON(secrets) and no secrets: inherit into an external reusable workflow"
  fi

  if [[ -n "$_sc_perm" ]]; then
    n=$(printf '%s\n' "$_sc_perm" | grep -c .)
    record "WARN" "P-561 Workflow token permissions" "$n job or workflow location(s) have no permissions block (the token falls back to the repository default, which may be read-write) or set permissions: write-all" "$(printf '%s\n' "$_sc_perm" | _pq_show)"
  else
    record "PASS" "P-561 Workflow token permissions" "Every job has an explicit, non-write-all permissions block"
  fi
fi
