#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-580
name: Cross-Account and Third-Party Cloud Trust
description: Finds cloud trust relationships that let another party act inside the account without a second factor of context. AWS role trust policies that name another account's root or a wildcard principal for sts:AssumeRole with no Condition (ExternalId, source IP, organisation, source ARN); Entra ID application and service-principal passwords with no end date or a lifetime beyond one year, and standing application permissions such as Directory.ReadWrite.All; and GCP bindings that give roles/owner or roles/editor to allUsers or to a literal service account from another project.
category: infra-scan
severity: high
languages: any
min_tier: free
runtime_class: static-grep
evidence_required: false
version: 1.0.0
added_in: 1.9.0
author_name: Preston-Check Maintainers
author_github: prestoncheck
frameworks: PCI-DSS:4.0:7.2.1, PCI-DSS:4.0:8.6.3, SOC2:TSC-2017:CC6.1, SOC2:TSC-2017:CC9.2, ISO-27001:2022:5.19, ISO-27001:2022:8.2, NIST-CSF:2.0:PR.AA, NIST-CSF:2.0:GV.SC, DORA:Art.28, CIS-v8:5.4
cwe: 284, 732
tags: incident-2026,fintech-cloud-api
false_positive_rate: medium
performance_class: fast
origin: Qubole cross-account AWS role abuse, reported by Wiz in October 2026: vendor credentials assumed customer IAM roles whose trust policy named the vendor account root with no source-IP condition, many of them dormant; taken from the vendor write-up, not from a post-mortem.
PRESTON_META

echo "P-580: Cross-Account and Third-Party Cloud Trust"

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

# --- fin-parse:begin (byte-identical in P-580..P-588; the family test enforces it)
# A parser that fails (awk error, unreadable file) must never read as "nothing found": the failure is
# remembered, no PASS or SKIP is recorded for the site that failed, and the check ends in a WARN that
# names the files the parser was given. Output is collected into the variable named by $1, and the
# parser's status never depends on a reader that exits early. Nothing large travels through the
# environment: a string over the OS limit makes exec fail with E2BIG, awk never runs, and the result
# reads as empty. File lists go on stdin.
#
# Filters inside $(...) pipelines run in subshells that cannot set a variable here, so a failing
# filter appends to a scratch file and _fin_site_end turns that into the site's result.
_FIN_PARSE_BAD=""
_FIN_SITE_OK=1
_fin_note_fail() { _FIN_SITE_OK=0; _FIN_PARSE_BAD="$_FIN_PARSE_BAD$1"$'\n'; }
_FIN_FAIL_FILE="$(mktemp "${TMPDIR:-/tmp}/fin-parse.XXXXXX" 2>/dev/null)" || _FIN_FAIL_FILE=""
[[ -n "$_FIN_FAIL_FILE" ]] || _fin_note_fail "$SRC"
_fin_awk() {
  local _o _rc
  _o="$(set -o pipefail; printf '%s\n' "$2" | tr '\n' '\0' | PFX="$SRC/" LC_ALL=C xargs -0 awk "$3" 2>/dev/null)"; _rc=$?
  _FIN_SITE_OK=1
  [[ "$_rc" -eq 0 ]] || _fin_note_fail "$2"
  printf -v "$1" '%s' "$_o"
}
_fin_filter() {
  LC_ALL=C awk "$@" && return 0
  [[ -z "$_FIN_FAIL_FILE" ]] || printf 'x\n' >> "$_FIN_FAIL_FILE"
  return 1
}
_fin_keep_listed() {
  { printf '%s\n@@FIN-HITS@@\n' "$1"; cat; } | _fin_filter -F: 'BEGIN { ph = 0 } ph == 0 { if ($0 == "@@FIN-HITS@@") ph = 1; else ok[$0] = 1; next } ($1 in ok)'
}
_fin_site_end() {
  [[ -n "$_FIN_FAIL_FILE" && -s "$_FIN_FAIL_FILE" ]] || return 0
  : > "$_FIN_FAIL_FILE"
  _fin_note_fail "$1"
}
_fin_parse_report() {
  _fin_site_end "$SRC"
  [[ -z "$_FIN_FAIL_FILE" ]] || rm -f "$_FIN_FAIL_FILE"
  [[ -n "$_FIN_PARSE_BAD" ]] || return 0
  record "WARN" "$1 Parser coverage" "A file could not be parsed (awk failed); findings above may be incomplete" "$(printf '%s\n' "$_FIN_PARSE_BAD" | sed '/^$/d;s/$/:1/' | _pq_show)"
}
# --- fin-parse:end

# --- AWS: sts:AssumeRole trust that names another account's root or a wildcard, with no Condition ---
# The statement is found by indentation: from the nearest enclosing statement opener up to the next
# line that is not indented deeper. If no opener is found within 40 lines the whole file is the unit.
AWK_AWS='
function ind(s,  m) { m = s; sub(/[^ \t].*$/, "", m); return length(m) }
function flush(   i, j, k, s, e, si, wi, u, act, con) {
  for (i = 1; i <= n; i++) {
    if (L[i] !~ PRI) continue
    s = 0; wi = ind(L[i])
    for (j = i; j >= 1 && j >= i - 40; j--)
      if (L[j] ~ STA && (j == i || ind(L[j]) < wi)) { s = j; break }
    if (s == 0) { s = 1; e = n }
    else {
      si = ind(L[s]); e = n
      for (k = i + 1; k <= n; k++)
        if (L[k] !~ /^[ \t]*$/ && ind(L[k]) <= si) { e = (L[k] ~ STA) ? k - 1 : k; break }
    }
    act = 0; con = 0
    for (u = s; u <= e; u++) { if (L[u] ~ ACT) act = 1; if (L[u] ~ CON) con = 1 }
    if (act && !con) print F ":" i
  }
  n = 0
}
BEGIN {
  PRI = "arn:aws[a-z-]*:iam::[0-9]+:root|AWS\"?[ \t]*[:=][ \t]*[\"\047]?\\*[\"\047]?[ \t,]*$|AWS\"?[ \t]*[:=][ \t]*\\[[ \t]*[\"\047]\\*[\"\047]|Principal\"?[ \t]*[:=][ \t]*[\"\047]\\*[\"\047]|identifiers[ \t]*=[ \t]*\\[[ \t]*\"\\*\"|AWS\"?[ \t]*[:=][ \t]*[\"\047][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][\"\047]"
  STA = "^[ \t]*(-[ \t]+(Effect|Sid|Principal|NotPrincipal|Action|Condition)[ \t]*:|statement[ \t]*\\{|\\{[ \t]*,?[ \t]*$|-?[ \t]*\\{[ \t]*\"(Effect|Sid|Principal)\")"
  ACT = "AssumeRole"
  CON = "(^|[^A-Za-z0-9_])[Cc]ondition([^A-Za-z0-9_]|$)"
}
FNR == 1 { if (n > 0) flush(); F = FILENAME }
{ L[++n] = $0 }
END { if (n > 0) flush() }
'

# --- Entra ID: application and service-principal passwords with no end date or a lifetime over a year ---
AWK_AZ='
function ind(s,  m) { m = s; sub(/[^ \t].*$/, "", m); return length(m) }
function num(s,  t) { t = s; sub(/^[^0-9]*/, "", t); sub(/[^0-9].*$/, "", t); return t + 0 }
function flush(   i, k, e, si, hasend, bad, endd, st, p, y, md, ys, msd) {
  for (i = 1; i <= n; i++) {
    if (L[i] !~ /^[ \t]*resource[ \t]+"azuread_(application|service_principal)_password"/) continue
    si = ind(L[i]); e = n
    for (k = i + 1; k <= n; k++) if (L[k] ~ /^[ \t]*\}[ \t]*$/ && ind(L[k]) <= si) { e = k; break }
    hasend = 0; bad = 0; endd = ""; st = ""
    for (k = i + 1; k <= e; k++) {
      if (L[k] ~ /^[ \t]*end_date_relative[ \t]*=/) {
        hasend = 1
        if (L[k] ~ /"[0-9]+h/) { p = L[k]; sub(/^[^"]*"/, "", p); if (num(p) > 8760) bad = 1 }
      } else if (L[k] ~ /^[ \t]*end_date[ \t]*=/) {
        hasend = 1
        if (L[k] ~ /"[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/) { endd = L[k]; sub(/^[^"]*"/, "", endd) }
      } else if (L[k] ~ /^[ \t]*start_date[ \t]*=/ && L[k] ~ /"[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/) {
        st = L[k]; sub(/^[^"]*"/, "", st)
      }
    }
    if (!hasend) bad = 1
    if (endd != "") {
      y = substr(endd, 1, 4) + 0; md = substr(endd, 6, 2) * 100 + substr(endd, 9, 2)
      if (st != "") {
        ys = substr(st, 1, 4) + 0; msd = substr(st, 6, 2) * 100 + substr(st, 9, 2)
        if (y - ys >= 2 || (y - ys == 1 && md > msd)) bad = 1
      } else if (y >= 2040) bad = 1
    }
    if (bad) print F ":" i
  }
  n = 0
}
FNR == 1 { if (n > 0) flush(); F = FILENAME }
{ L[++n] = $0 }
END { if (n > 0) flush() }
'

# --- GCP: roles/owner or roles/editor bound to allUsers or to a literal service account of another project ---
AWK_GCP='
function ind(s,  m) { m = s; sub(/[^ \t].*$/, "", m); return length(m) }
function flush(   i, j, k, s, e, si, wi, u, bad, proj, who, dom) {
  for (i = 1; i <= n; i++) {
    if (L[i] !~ ROLE) continue
    s = i; e = i; wi = ind(L[i])
    for (j = i; j >= 1 && j >= i - 40; j--)
      if (L[j] ~ STA && (j == i || ind(L[j]) < wi)) { s = j; break }
    if (s != i || L[i] ~ STA) {
      si = ind(L[s]); e = n
      for (k = i + 1; k <= n; k++)
        if (L[k] !~ /^[ \t]*$/ && ind(L[k]) <= si) { e = (L[k] ~ STA) ? k - 1 : k; break }
    }
    proj = ""; bad = 0
    for (u = s; u <= e; u++) if (L[u] ~ /^[ \t]*project[ \t]*=[ \t]*"[A-Za-z0-9-]+"/) { proj = L[u]; sub(/^[^"]*"/, "", proj); sub(/".*$/, "", proj) }
    for (u = s; u <= e; u++) {
      if (L[u] ~ /allUsers|allAuthenticatedUsers/) bad = 1
      else if (L[u] ~ /serviceAccount:[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\.gserviceaccount\.com/) {
        who = L[u]; sub(/^.*serviceAccount:[A-Za-z0-9._-]+@/, "", who); sub(/\.gserviceaccount\.com.*$/, "", who)
        dom = who; sub(/\.iam$/, "", dom)
        if (proj == "" || dom != proj) bad = 1
      }
    }
    if (bad) print F ":" i
  }
  n = 0
}
BEGIN {
  ROLE = "roles/(owner|editor)([^A-Za-z0-9_]|$)"
  STA = "^[ \t]*(resource[ \t]+\"|-[ \t]+(role|members|member)[ \t]*:|\\{[ \t]*,?[ \t]*$)"
}
FNR == 1 { if (n > 0) flush(); F = FILENAME }
{ L[++n] = $0 }
END { if (n > 0) flush() }
'

# Application permission names that grant tenant-wide standing access. Delegated scopes (User.Read,
# a bare Mail.ReadWrite in an MSAL scopes list) are not reported: only IaC files that also create
# Entra applications or app-role assignments are considered.
PERM_RE='(^|[^A-Za-z0-9_.])(Directory\.(Read|ReadWrite)\.All|Mail\.(Read|ReadWrite|Send)(\.All)?|User\.(Read|ReadWrite)\.All|Application\.ReadWrite\.All|RoleManagement\.ReadWrite\.Directory|Files\.ReadWrite\.All|Sites\.(FullControl|ReadWrite)\.All|Group\.ReadWrite\.All)([^A-Za-z0-9_.]|$)'
ENTRA_CTX='azuread_(application|service_principal|app_role_assignment)|requiredResourceAccess|az[[:space:]]+ad[[:space:]]+(app|sp)'
GCP_CTX='google_[a-z_]*iam[a-z_]*|gcloud[[:space:]].*iam|roles/(owner|editor)'

aws_files="$(_pq_files 'AssumeRole' "${_PQ_CONF[@]}")"
if [[ -z "$aws_files" ]]; then
  record "SKIP" "P-580 Cross-account role trust" "No IAM role trust policy found"
else
  _fin_awk aws_hits "$aws_files" "$AWK_AWS"
  if [[ -n "$aws_hits" ]]; then
    cnt=$(printf '%s\n' "$aws_hits" | wc -l | tr -d ' ')
    record "WARN" "P-580 Cross-account role trust" "$cnt AssumeRole trust statement(s) name another account's root or a wildcard principal with no Condition (sts:ExternalId, aws:SourceIp, aws:PrincipalOrgID, aws:SourceArn)" "$(printf '%s\n' "$aws_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-580 Cross-account role trust" "Every AssumeRole trust statement is scoped to a named principal or carries a Condition"
  fi
fi

entra_files="$(_pq_files "$ENTRA_CTX" "${_PQ_CONF[@]}" --include='*.bicep')"
if [[ -z "$entra_files" ]]; then
  record "SKIP" "P-580 Entra ID credentials and permissions" "No Entra ID application or service-principal definitions found"
else
  pw_hits=""; _fin_awk pw_hits "$entra_files" "$AWK_AZ"
  perm_hits="$(_pq_scan "$PERM_RE" "${_PQ_CONF[@]}" --include='*.bicep' | _fin_filter -F: '{ t = $0; sub(/^[^:]*:[^:]*:/, "", t); if (t !~ /oauth2|[Dd]elegated|[Ss]cope/) print }' | _fin_keep_listed "$entra_files")"
  _fin_site_end "$entra_files"
  entra_hits="$(printf '%s\n%s\n' "$pw_hits" "$perm_hits" | sed '/^$/d')"
  if [[ -n "$entra_hits" ]]; then
    cnt=$(printf '%s\n' "$entra_hits" | wc -l | tr -d ' ')
    record "WARN" "P-580 Entra ID credentials and permissions" "$cnt Entra ID finding(s): a password with no end date or a lifetime over one year, or a standing application permission (Directory.ReadWrite.All, Mail.ReadWrite, User.Read.All and similar)" "$(printf '%s\n' "$entra_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-580 Entra ID credentials and permissions" "Entra ID passwords carry an end date within a year and no tenant-wide application permission is requested"
  fi
fi

gcp_files="$(_pq_files "$GCP_CTX" "${_PQ_CONF[@]}")"
if [[ -z "$gcp_files" ]]; then
  record "SKIP" "P-580 GCP owner and editor bindings" "No GCP IAM bindings found"
else
  _fin_awk gcp_hits "$gcp_files" "$AWK_GCP"
  if [[ -n "$gcp_hits" ]]; then
    cnt=$(printf '%s\n' "$gcp_hits" | wc -l | tr -d ' ')
    record "WARN" "P-580 GCP owner and editor bindings" "$cnt binding(s) give roles/owner or roles/editor to allUsers or to a service account of another project" "$(printf '%s\n' "$gcp_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-580 GCP owner and editor bindings" "No roles/owner or roles/editor binding to allUsers or an external service account"
  fi
fi

_fin_parse_report "P-580"
