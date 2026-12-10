#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-588
name: Sensitive Payment Data in Logs
description: Finds log statements and logger configuration that write payment data to log stores, which are usually readable by far more people and systems than the database they were copied from. Reports logger, console and print calls that include card numbers, PANs, CVV or CVC, SSNs, identity-document paths, track data or PIN blocks; calls that log a whole request body or payload, anywhere for req.body and request.json style accessors and in payment, checkout, transfer, payout and webhook files for any body or payload variable; and debug or trace log levels set in production configuration. Redaction, masking, hashing and last-four are recognised and not reported. Complements P-18, P-21 and P-200, which cover Java-style log.level calls with a short field list.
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
frameworks: PCI-DSS:4.0:3.3.1, PCI-DSS:4.0:3.5.1, SOC2:TSC-2017:CC6.1, SOC2:TSC-2017:C1.1, ISO-27001:2022:8.11, ISO-27001:2022:8.15, NIST-CSF:2.0:PR.DS, DORA:Art.9, CIS-v8:8.2
cwe: 532
tags: incident-2026,fintech-cloud-api
false_positive_rate: medium
performance_class: fast
origin: Context only: claims published in December 2026 about a Nestle breach include 24.4 million payment-related log messages, but the claims are unconfirmed and the root cause is undisclosed, so this check rests on the general risk of verbose payment logging and not on a finding about how that incident happened.
PRESTON_META

echo "P-588: Sensitive Payment Data in Logs"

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

# A logging call, the sensitive names it may carry, and what counts as already protected.
LOGC='(^|[^A-Za-z0-9_])(log|logger|logging|console|print|println|printf|puts|slog|winston|pino|bunyan|syslog|nslog)[A-Za-z_.]*[[:space:]]*\('
SENS='card[_ -]?(number|no|num)|cardnumber|(^|[^a-z0-9])(pan|cvv2?|cvc2?|cvn|ssn|pin)([^a-z0-9]|$)|security[_ -]?code|social[_ -]?security|(national|tax)[_ -]?id|id[_ -]?(document|doc)|document[_ -]?(path|image|scan)|passport|track[_ -]?[12]|magstripe|pin[_ -]?block'
BODY='req\.body|request\.body|request\.json|get_json\(\)|request\.data|request\.form|ctx\.request\.body|c\.Body\(\)|rawBody|@RequestBody'
SAFE='mask|redact|[*][*][*]|last_?4|last_?four|tokeni[sz]|hash|sha[0-9]|truncat|[.]length|len[(]|obfuscat|sanitiz|scrub'
P588_PATH='checkout|payment|billing|transfer|payout|charge|webhook|(^|[^a-z])(pay|cards?)([^a-z]|$)'

# Filters over _pq_scan output (file:line:text). _p588_not looks at the matched text only, never at the
# path; _p588_pay keeps the hits whose path, relative to the scan root, looks like a payment route.
_p588_not() { RE="$1" _fin_filter -F: '{ t = $0; sub(/^[^:]*:[^:]*:/, "", t); if (tolower(t) !~ ENVIRON["RE"]) print }'; }
_p588_pay() { PFX="$SRC/" PATHRE="$P588_PATH" _fin_filter -F: '{ r = $1; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1); if (tolower(r) ~ ENVIRON["PATHRE"]) print }'; }

# A debug, trace or all log level in a file that is, or says it is, production configuration.
AWK_DBG='
function flush(   i) { if (prod) for (i = 1; i <= nd; i++) print F ":" dl[i]; nd = 0 }
FNR == 1 {
  if (F != "") flush()
  F = FILENAME; r = FILENAME; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1)
  r = tolower(r); gsub(/(non|pre|not)[-_ ]?prod(uction)?/, "", r)
  prod = (r ~ PRPATH); nd = 0; prev = ""
}
{
  s = tolower($0)
  if (s ~ DBG || (prev ~ /log[_.-]?level/ && s ~ /value[ \t]*:[ \t]*["\047]?(debug|trace|all)["\047]?([ \t,;]|$)/)) dl[++nd] = FNR
  if (s ~ PRENV) prod = 1
  prev = s
}
END { if (F != "") flush() }
BEGIN {
  PRPATH = "(^|[^a-z0-9])(prod|production|prd)([^a-z0-9]|$)"
  PRENV = "(environment|env|node_env|app_env|rails_env|stage|profile|spring[.]profiles[.]active)[^\n]*[\"\047:= ]+(production|prod|prd)([^a-z0-9]|$)"
  DBG = "(log[_.-]?level|loglevel|logging[.]level[a-z.]*|(^|[^a-z])level)[ \t]*[:=][ \t]*[\"\047]?(debug|trace|all)[\"\047]?([ \t,;]|$)"
}
'

log_files="$(_pq_files -i "$LOGC" "${_PQ_CODE[@]}")"
CFG_RE='(log[_.-]?level|loglevel|logging\.level[A-Za-z.]*|(^|[^a-z])level)[[:space:]]*[:=][[:space:]]*["'"'"']?(debug|trace|all)(["'"'"']|[[:space:]]|,|;|$)|log[_.-]?level'
cfg_files="$(_pq_files -i "$CFG_RE" "${_PQ_CONF[@]}" --include='.env.*' --include='*.env')"

if [[ -z "$log_files" && -z "$cfg_files" ]]; then
  record "SKIP" "P-588 Payment data in logs" "No logging calls or log-level configuration found"
else
  if [[ -z "$log_files" ]]; then
    record "SKIP" "P-588 Payment data in log statements" "No logging calls found"
    record "SKIP" "P-588 Request bodies in logs" "No logging calls found"
  else
    _FIN_SITE_OK=1
    sens_hits="$(_pq_scan -i "${LOGC}[^;]*(${SENS})" "${_PQ_CODE[@]}" | _p588_not "$SAFE")"
    _fin_site_end "$SRC"
    if [[ -n "$sens_hits" ]]; then
      cnt=$(printf '%s\n' "$sens_hits" | wc -l | tr -d ' ')
      record "WARN" "P-588 Payment data in log statements" "$cnt log statement(s) include a card number, PAN, CVV, SSN, identity-document path, track data or PIN block" "$(printf '%s\n' "$sens_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
      record "PASS" "P-588 Payment data in log statements" "No log statement includes card, CVV, SSN or identity-document data"
    fi

    _FIN_SITE_OK=1
    body_any="$(_pq_scan -i "${LOGC}[^;]*(${BODY})" "${_PQ_CODE[@]}" | _p588_not "$SAFE")"
    body_pay="$(_pq_scan -i "${LOGC}[^;]*[^A-Za-z0-9_](body|payload)([^A-Za-z0-9_]|\$)|(^|[^A-Za-z0-9_])(debug|trace)[A-Za-z_]*[[:space:]]*\([^;]*(request|response|event)" "${_PQ_CODE[@]}" | _p588_not "$SAFE" | _p588_pay)"
    _fin_site_end "$SRC"
    body_hits="$(printf '%s\n%s\n' "$body_any" "$body_pay" | sed '/^$/d' | cut -d: -f1,2 | LC_ALL=C sort -u)"
    if [[ -n "$body_hits" ]]; then
      cnt=$(printf '%s\n' "$body_hits" | wc -l | tr -d ' ')
      record "WARN" "P-588 Request bodies in logs" "$cnt log statement(s) write a whole request body or payload, which on a payment route carries card and identity data" "$(printf '%s\n' "$body_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
      record "PASS" "P-588 Request bodies in logs" "No log statement writes a whole request body or payload on a payment route"
    fi
  fi

  if [[ -z "$cfg_files" ]]; then
    record "SKIP" "P-588 Debug logging in production" "No log-level configuration found"
  else
    _fin_awk dbg_hits "$cfg_files" "$AWK_DBG"
    if [[ -n "$dbg_hits" ]]; then
      cnt=$(printf '%s\n' "$dbg_hits" | wc -l | tr -d ' ')
      record "WARN" "P-588 Debug logging in production" "$cnt production configuration line(s) set a debug, trace or all log level, which writes request and payment detail to the log store" "$(printf '%s\n' "$dbg_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
      record "PASS" "P-588 Debug logging in production" "No production configuration sets a debug or trace log level"
    fi
  fi
fi

_fin_parse_report "P-588"
