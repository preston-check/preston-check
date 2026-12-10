#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-586
name: Integration OAuth Token Hygiene
description: Finds code and configuration that request or keep third-party OAuth credentials with more reach or lifetime than the integration needs. Reports scope requests of *, full_access, all or admin, and api combined with offline_access or refresh_token; refresh tokens persisted in a column or field with no expiry, rotation or revocation anywhere in the same file; access, refresh and id tokens written to logs or placed in URL query strings; and literal credentials that sit within a few lines of a note saying the integration is retired, deprecated or unused. A stolen long-lived token from an integration vendor is a credential for every customer that granted it.
category: code-scan
severity: medium
languages: any
min_tier: free
runtime_class: static-grep
evidence_required: false
version: 1.0.0
added_in: 1.9.0
author_name: Preston-Check Maintainers
author_github: prestoncheck
frameworks: PCI-DSS:4.0:7.2.2, PCI-DSS:4.0:8.6.2, SOC2:TSC-2017:CC6.1, SOC2:TSC-2017:CC9.2, ISO-27001:2022:5.17, ISO-27001:2022:5.19, NIST-CSF:2.0:PR.AA, NIST-CSF:2.0:GV.SC, OWASP-API:2023:API2, DORA:Art.28, CIS-v8:6.2
cwe: 613, 522, 598
tags: incident-2026,fintech-cloud-api
false_positive_rate: high
performance_class: fast
origin: Klue in June 2026, where a dormant 2022 service-account credential is reported to have let attackers harvest customers' OAuth tokens (FINRA alert), following the Salesloft Drift and Gainsight OAuth-token thefts of 2025; vendor and regulator write-ups, not post-mortems.
PRESTON_META

echo "P-586: Integration OAuth Token Hygiene"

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

# A refresh-token column or field with no expiry, rotation or revocation anywhere in the same file.
# A definition is a name followed by a type or a column constructor, so reading a token does not count.
AWK_RT='
function isdef(s, nm) {
  if (s ~ ("^[ \t]*[`\"\047]?" nm "[`\"\047]?[ \t]+(varchar|char|text|bytea|blob|binary|varbinary|longtext|mediumtext|json|jsonb|bytes|string|buffer)([^a-z0-9_]|$)")) return 1
  if (s ~ ("^[ \t]*[`\"\047]?" nm "[`\"\047]?[ \t]*=[ \t]*(column|mapped_column|db[.]column|sa[.]column|sqlalchemy[.]column|models[.][a-z]*field|field[(])")) return 1
  if (s ~ ("(^|[^a-z0-9_])" nm "[?]?:[ \t]*(string|buffer|uint8array|bytes)[ \t]*;?[ \t]*$")) return 1
  if (s ~ ("(string|byte\\[\\]|bytes)[ \t]+" nm "[ \t]*(;|=)")) return 1
  return 0
}
function flush() { if (kl && !ex) print F ":" kl; kl = 0; ex = 0 }
FNR == 1 { if (F != "") flush(); F = FILENAME }
{
  s = tolower($0)
  if (!kl && isdef(s, "refresh_?token")) kl = FNR
  if (s ~ /expir|ttl|rotat|revok|valid_?until|not_?after|max_?age|lifetime/) ex = 1
}
END { if (F != "") flush() }
'

# A literal credential within three lines of a note that the integration is retired.
AWK_RET='
function flush(   i, j, s) {
  for (i = 1; i <= n; i++) {
    s = tolower(L[i])
    if (s !~ CRED || s !~ LIT) continue
    for (j = i - 3; j <= i + 3; j++)
      if (j >= 1 && j <= n && tolower(L[j]) ~ RETIRED) { print F ":" i; break }
  }
  n = 0
}
BEGIN {
  CRED = "client_?secret|refresh_?token|access_?token|api_?key|service_?account|private_?key|webhook_?secret|secret_?key"
  LIT = "[:=][ \t]*[\"\047][^\"\047 $][^\"\047 ][^\"\047 ][^\"\047 ][^\"\047 ][^\"\047 ][^\"\047 ]"
  RETIRED = "retired|decommission|deprecated|no longer (used|needed|required)|unused|obsolete|sunset|legacy integration|old integration|integration (is )?(disabled|removed)"
}
FNR == 1 { if (n > 0) flush(); F = FILENAME }
{ L[++n] = $0 }
END { if (n > 0) flush() }
'

# Filters over _pq_scan output (file:line:text) that look at the matched text only, never at the path.
_p586_has() { RE="$1" _fin_filter -F: '{ t = $0; sub(/^[^:]*:[^:]*:/, "", t); if (tolower(t) ~ ENVIRON["RE"]) print }'; }
_p586_not() { RE="$1" _fin_filter -F: '{ t = $0; sub(/^[^:]*:[^:]*:/, "", t); if (tolower(t) !~ ENVIRON["RE"]) print }'; }

OAUTH_RE='oauth|refresh_?token|access_?token|offline_access|client_?secret'
oauth_files="$(_pq_files -i "$OAUTH_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}")"
if [[ -z "$oauth_files" ]]; then
  record "SKIP" "P-586 OAuth token hygiene" "No OAuth integration code or configuration found"
else
  # 1. Broad scopes.
  _FIN_SITE_OK=1
  scope_any="$(_pq_scan -i "scopes?[\"']?[[:space:]]*[:=][[:space:]]*[\[(]?[[:space:]]*[\"'](\*|full[_-]?access|all|admin|read[_-]?write[_-]?all)[\"']|scope=(\*|full_access|all)([&\"' ]|\$)|https://mail\.google\.com/|auth/cloud-platform([\"' ,)]|\$)" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}")"
  scope_api="$(_pq_scan -i "scopes?[\"']?[[:space:]]*[:=][^;]*(offline_access|refresh_token)" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | _p586_has '(^|[^a-z_])(api|full)([^a-z_]|$)')"
  _fin_site_end "$SRC"
  scope_hits="$(printf '%s\n%s\n' "$scope_any" "$scope_api" | sed '/^$/d' | cut -d: -f1,2 | LC_ALL=C sort -u)"
  if [[ -n "$scope_hits" ]]; then
    cnt=$(printf '%s\n' "$scope_hits" | wc -l | tr -d ' ')
    record "WARN" "P-586 Broad OAuth scopes" "$cnt OAuth scope request(s) ask for everything (*, full_access, all, admin) or for api together with offline_access: an integration should hold the narrowest scope it uses" "$(printf '%s\n' "$scope_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-586 Broad OAuth scopes" "No OAuth scope request asks for a wildcard or for api with offline access"
  fi

  # 2. Persisted refresh tokens with no expiry or rotation.
  rt_files="$(_pq_files -i 'refresh_?token' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" --include='*.prisma')"
  rt_hits=""
  _FIN_SITE_OK=1
  if [[ -n "$rt_files" ]]; then
    _fin_awk rt_hits "$rt_files" "$AWK_RT"
  fi
  if [[ -n "$rt_hits" ]]; then
    cnt=$(printf '%s\n' "$rt_hits" | wc -l | tr -d ' ')
    record "WARN" "P-586 Refresh tokens without expiry" "$cnt file(s) persist a refresh token with no expiry, rotation, revocation or lifetime anywhere in the same file" "$(printf '%s\n' "$rt_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-586 Refresh tokens without expiry" "No persisted refresh token is defined without an expiry or rotation marker"
  fi

  # 3. Tokens in logs or URLs.
  _FIN_SITE_OK=1
  log_hits="$(_pq_scan -i '(log|logger|logging|console|print|println|printf|puts|debug|info|warn|error)[A-Za-z_.]*\([^;]*(access|refresh|id)[_-]?token' "${_PQ_CODE[@]}" | _p586_not 'mask|redact|[*][*][*]|[.]length|len[(]|sha[0-9]|hash|is_?none|[!=]=[ \t]*(nil|null)|isempty|not[ \t]+(set|found)|missing')"
  url_hits="$(_pq_scan -i '[?&](access|refresh|id)_?token=' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}")"
  _fin_site_end "$SRC"
  tok_hits="$(printf '%s\n%s\n' "$log_hits" "$url_hits" | sed '/^$/d' | cut -d: -f1,2 | LC_ALL=C sort -u)"
  if [[ -n "$tok_hits" ]]; then
    cnt=$(printf '%s\n' "$tok_hits" | wc -l | tr -d ' ')
    record "WARN" "P-586 OAuth tokens in logs or URLs" "$cnt site(s) write an access, refresh or id token to a log or put it in a URL query string, where proxies, browsers and log stores keep it" "$(printf '%s\n' "$tok_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-586 OAuth tokens in logs or URLs" "No access, refresh or id token is logged or placed in a URL query string"
  fi

  # 4. Credentials left behind by a retired integration.
  # Only files that hold both a retirement note and a literal credential are read line by line.
  ret_files="$( { _pq_files -i 'retired|decommission|deprecated|no longer|unused|obsolete|sunset|legacy integration|old integration|integration (is )?(disabled|removed)' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}"; _pq_files -i "(client_?secret|refresh_?token|access_?token|api_?key|service_?account|private_?key|webhook_?secret|secret_?key)[^=:]*[:=][[:space:]]*[\"'][^\"' \$]" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}"; } | LC_ALL=C sort | uniq -d )"
  ret_hits=""
  _FIN_SITE_OK=1
  if [[ -n "$ret_files" ]]; then
    _fin_awk ret_hits "$ret_files" "$AWK_RET"
  fi
  if [[ -n "$ret_hits" ]]; then
    cnt=$(printf '%s\n' "$ret_hits" | wc -l | tr -d ' ')
    record "WARN" "P-586 Retired integration credentials" "$cnt literal credential(s) sit next to a note that the integration is retired, deprecated or unused: revoke them at the provider and delete them here" "$(printf '%s\n' "$ret_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-586 Retired integration credentials" "No literal credential is marked as belonging to a retired integration"
  fi
fi

_fin_parse_report "P-586"
