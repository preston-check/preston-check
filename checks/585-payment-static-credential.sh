#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-585
name: Payment Initiation Authorised by a Static Credential
description: Finds payment, transfer, payout, disbursement and Pix endpoints that authorise a caller with only a static API key or service credential read from the request, in a file that has no step-up, dual-control or maker-checker marker. A key that can move money on its own turns one stolen vendor or service credential into an unlimited payout path. Covers what P-12, P-73, P-77, P-320 and P-330 do not look at, which is the authentication mechanism of the initiating handler rather than limits, balances or approval anywhere in the repository.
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
frameworks: PCI-DSS:4.0:8.6.1, PCI-DSS:4.0:8.6.3, SOC2:TSC-2017:CC6.1, SOC2:TSC-2017:CC6.3, ISO-27001:2022:5.3, ISO-27001:2022:8.2, NIST-CSF:2.0:PR.AA, OWASP-API:2023:API6, DORA:Art.9, CIS-v8:6.8
cwe: 306, 862
tags: incident-2026,fintech-cloud-api
false_positive_rate: medium
performance_class: fast
origin: The Sinqia and Pix incident of 29 August 2025, in which about R$710 million left Brazilian institutions through legitimate IT-vendor credentials as disclosed in Evertec's 8-K, and the CRAFTY FALCON intrusions reported in late 2026, where agents are said to have called victims' own payment APIs; the second attribution is unconfirmed.
PRESTON_META

echo "P-585: Payment Initiation Authorised by a Static Credential"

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

# A file is reported when it defines a payment-initiation endpoint, reads a static credential from the
# incoming request (an API-key header, basic auth, a service token), and holds no step-up, dual-control
# or maker-checker marker. Outbound calls that send the service's own key to a provider are not inbound
# authorisation and are not matched. Authentication done in middleware that lives in another file is
# not visible here, which is why this is a warning.
AWK_PAY='
function flush() { if (rl && st && !ap) print F ":" rl; rl = 0; st = 0; ap = 0 }
FNR == 1 { if (F != "") flush(); F = FILENAME }
{
  s = tolower($0)
  if (!rl && s ~ ROUTE && !(s ~ /methods/ && s !~ /post|put/)) rl = FNR
  if (!rl && s ~ DEFN) rl = FNR
  if (s ~ STATIC) st = 1
  if (s ~ APPR) ap = 1
}
END { if (F != "") flush() }
BEGIN {
  NAMES = "(initiate_?payment|initiate_?transfer|create_?transfer|create_?payout|create_?disbursement|create_?pix|send_?pix|send_?payment|execute_?transfer|process_?payout|disburse)"
  ROUTE = "(^|[^a-z])(post|put|route|postmapping|requestmapping|handlefunc|handle|add_url_rule|path)([^a-z]|$)[^;]*[\"\047/](payouts?|transfers?|disburse(ments?)?|pix|payments?|initiate[-_]?payment|send[-_]?payment|wire[-_]?transfers?)([\"\047/ ?]|$)"
  DEFN = "((def|function|func|async|public|private|protected|fun)[^(=]*" NAMES "[ \t]*[(<])|((const|let|var|exports[.]|module[.]exports[.])[ \t]*" NAMES "[ \t]*[:=])"
  STATIC = "(req|request|ctx)[a-z_.]*(headers?|get|getheader)[^;]*(x-api-key|api[-_]?key|apikey)|require_?api_?key|api_?key_?(auth|required|middleware|guard)|(check|validate|verify)_?api_?key|basic_?auth|httpbasic|service_?(auth|account|credential|token)|shared_?secret|internal_?(token|auth)|static_?token|machine_?token"
  APPR = "approver|four[-_ ]?eyes|maker[-_ ]?checker|second[-_ ]?approval|requires?_?approval|step[-_ ]?up|dual[-_ ]?control|pending[-_ ]?approval|approval[-_ ]?(workflow|queue|required|status)|co[-_ ]?sign|two[-_ ]?person|manual[-_ ]?approval"
}
'

PAY_ROUTE_RE='(^|[^A-Za-z])(post|put|route|PostMapping|RequestMapping|HandleFunc|Handle|add_url_rule|path)([^A-Za-z]|$)[^;]*["'"'"'/](payouts?|transfers?|disburse(ments?)?|pix|payments?|initiate[-_]?payment|send[-_]?payment|wire[-_]?transfers?)(["'"'"'/ ?]|$)|(def|function|func|async|public|private|protected|fun)[^(=]*(initiate_?payment|initiate_?transfer|create_?transfer|create_?payout|create_?disbursement|create_?pix|send_?pix|send_?payment|execute_?transfer|process_?payout|disburse)[[:space:]]*[(<]|(const|let|var|exports\.)[[:space:]]*(initiate_?payment|create_?transfer|create_?payout|send_?pix|send_?payment|execute_?transfer|process_?payout)[[:space:]]*[:=]'

pay_files="$(_pq_files -i "$PAY_ROUTE_RE" "${_PQ_CODE[@]}")"
if [[ -z "$pay_files" ]]; then
  record "SKIP" "P-585 Payment initiation auth" "No payment, transfer, payout or Pix initiation endpoint found"
else
  _fin_awk pay_hits "$pay_files" "$AWK_PAY"
  if [[ -n "$pay_hits" ]]; then
    cnt=$(printf '%s\n' "$pay_hits" | wc -l | tr -d ' ')
    record "WARN" "P-585 Payment initiation auth" "$cnt payment-initiation handler file(s) authorise with a static API key or service credential and hold no step-up, dual-control or maker-checker marker" "$(printf '%s\n' "$pay_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-585 Payment initiation auth" "No payment-initiation handler relies on a static credential alone"
  fi
fi

_fin_parse_report "P-585"
