#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-583
name: Third-Party Scripts and CSP on Payment Pages
description: Finds the conditions that let a script injected through a third-party widget skim a checkout. Reports externally hosted script tags on checkout, payment, card and billing pages that carry no Subresource Integrity attribute (PCI DSS 4.0 requirement 6.4.3), Content-Security-Policy configuration (helmet, nginx add_header, Next.js headers, meta http-equiv) that allows unsafe-inline or unsafe-eval in script-src or default-src or a wildcard script-src or connect-src, and payment pages in a repository that defines no Content-Security-Policy at all, which leaves nothing to detect or limit a tampered script (requirement 11.6.1).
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
frameworks: PCI-DSS:4.0:6.4.3, PCI-DSS:4.0:11.6.1, SOC2:TSC-2017:CC6.8, ISO-27001:2022:8.26, ISO-27001:2022:8.28, NIST-CSF:2.0:PR.DS, OWASP-Top-10:2021:A08, CIS-v8:16.4
cwe: 829, 353, 693
tags: incident-2026,fintech-cloud-api
false_positive_rate: medium
performance_class: fast
origin: A payment-widget skimmer reported by Guardio in November 2026 ran on the checkouts of about 80 US newspapers that all loaded the Naviga widget; the figures come from the researcher's write-up, not from a post-mortem.
PRESTON_META

echo "P-583: Third-Party Scripts and CSP on Payment Pages"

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

# Markup and template files that can carry a script tag or a CSP meta tag.
_P583_MARKUP=(--include='*.html' --include='*.htm' --include='*.ejs' --include='*.hbs' --include='*.handlebars' --include='*.erb' --include='*.twig' --include='*.jinja' --include='*.jinja2' --include='*.j2' --include='*.njk' --include='*.liquid' --include='*.mustache' --include='*.vue' --include='*.svelte' --include='*.cshtml' --include='*.razor' --include='*.jsx' --include='*.tsx' --include='*.php')
# What makes a file a payment page: its path, or card-entry markup and payment SDK calls in it.
P583_PATH='checkout|payment|billing|(^|[^a-z])(pay|cards?)([^a-z]|$)'
P583_CONTENT='autocomplete=.?cc-(number|csc|exp)|card[-_ ]?number|cardnumber|cc-number|data-stripe|Stripe\(|stripe\.elements|PaymentElement|card-element|payment-?form|braintree|adyen'
CSP_RE='content-security-policy|contentSecurityPolicy|script-src|scriptSrc|script_src|default-src|helmet'

# Keep the files whose path (relative to the scan root) looks like a payment route.
_p583_by_path() {
  PFX="$SRC/" PATHRE="$P583_PATH" _fin_filter '{ r = $0; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1); if (tolower(r) ~ ENVIRON["PATHRE"]) print $0 }'
}

# External script tags with no integrity attribute, and scripts injected from a literal https URL
# by a file that never sets an integrity value.
AWK_SRI='
function check(tag, ln,   t) {
  t = tolower(tag)
  if (t ~ /src[ \t]*=[ \t]*[{]?[ \t]*["\047`]?(https?:)?\/\/[a-z0-9]/ && t !~ /integrity[ \t]*=/ && t !~ /\/\/(localhost|127[.]0[.]0[.]1)/) print FILENAME ":" ln
}
function flush() {
  if (dyn && !hasint) print F ":" dyn
  dyn = 0; hasint = 0
}
FNR == 1 { if (seen) flush(); seen = 1; intag = 0; F = FILENAME }
{
  rest = $0; low = tolower($0)
  if (low ~ /\.src[ \t]*=[ \t]*["\047`]https?:\/\// && !dyn) dyn = FNR
  if (low ~ /integrity/) hasint = 1
  while (1) {
    if (!intag) {
      i = match(tolower(rest), /<script/)
      if (!i) break
      intag = 1; tagline = FNR; tag = ""; rest = substr(rest, i)
    }
    j = index(rest, ">")
    if (j == 0) { tag = tag " " rest; if (length(tag) > 2000) intag = 0; break }
    tag = tag " " substr(rest, 1, j); rest = substr(rest, j + 1); intag = 0; check(tag, tagline)
  }
}
END { if (seen) flush() }
'

# Weak CSP: unsafe-inline or unsafe-eval where scripts are governed, a wildcard script or connect
# source. Directive names are normalised (case, hyphens, underscores) so script-src, scriptSrc and
# script_src are the same; a directive stays current across the lines of a bracketed list.
AWK_CSP='
function norm(x) { x = tolower(x); gsub(/[-_]/, "", x); return x }
function dname(seg) {
  if (match(seg, /(scriptsrcelem|scriptsrcattr|scriptsrc|defaultsrc|connectsrc|stylesrcelem|stylesrcattr|stylesrc|imgsrc|fontsrc|framesrc|objectsrc|childsrc|mediasrc|workersrc|manifestsrc|formaction|frameancestors|baseuri)/)) return substr(seg, RSTART, RLENGTH)
  return ""
}
FNR == 1 { cur = ""; depth = 0 }
{
  np = split(norm($0), part, ";"); flag = 0
  for (q = 1; q <= np; q++) {
    d = dname(part[q]); if (d != "") cur = d
    if ((cur == "scriptsrc" || cur == "scriptsrcelem" || cur == "defaultsrc") && part[q] ~ /unsafeinline|unsafeeval/) flag = 1
    if ((cur == "scriptsrc" || cur == "scriptsrcelem" || cur == "connectsrc") && part[q] ~ /(^|[ \t"\047\[,(])\*([ \t"\047\],;)]|$)/) flag = 1
  }
  if (flag) print FILENAME ":" FNR
  t = $0; o = gsub(/\[/, "", t); t = $0; c = gsub(/\]/, "", t); depth += o - c
  if (depth <= 0) { depth = 0; cur = "" }
}
'

_FIN_SITE_OK=1
page_files="$( { _pq_files '.' "${_P583_MARKUP[@]}" | _p583_by_path; _pq_files -i "$P583_CONTENT" "${_P583_MARKUP[@]}"; } | LC_ALL=C sort -u )"
route_files="$(_pq_files -i '<script|\.src[[:space:]]*=' "${_PQ_CODE[@]}" | _p583_by_path)"
_fin_site_end "$SRC"
paths_ok="$_FIN_SITE_OK"
sri_files="$(printf '%s\n%s\n' "$page_files" "$route_files" | sed '/^$/d' | LC_ALL=C sort -u)"

if [[ -z "$sri_files" ]]; then
  if [[ "$paths_ok" -eq 1 ]]; then
    record "SKIP" "P-583 Third-party scripts without SRI" "No checkout, payment or card pages found"
  fi
else
  _fin_awk sri_hits "$sri_files" "$AWK_SRI"
  if [[ -n "$sri_hits" ]]; then
    cnt=$(printf '%s\n' "$sri_hits" | wc -l | tr -d ' ')
    record "WARN" "P-583 Third-party scripts without SRI" "$cnt externally hosted script(s) on a payment page carry no integrity attribute: a change at the third party runs in the cardholder's browser" "$(printf '%s\n' "$sri_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 && "$paths_ok" -eq 1 ]]; then
    record "PASS" "P-583 Third-party scripts without SRI" "Every externally hosted script on a payment page carries an integrity attribute"
  fi
fi

csp_files="$(_pq_files -i "$CSP_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" "${_P583_MARKUP[@]}")"
if [[ -z "$csp_files" ]]; then
  record "SKIP" "P-583 Permissive CSP" "No Content-Security-Policy configuration found"
else
  _fin_awk csp_hits "$csp_files" "$AWK_CSP"
  if [[ -n "$csp_hits" ]]; then
    cnt=$(printf '%s\n' "$csp_hits" | wc -l | tr -d ' ')
    record "WARN" "P-583 Permissive CSP" "$cnt Content-Security-Policy line(s) allow unsafe-inline or unsafe-eval in script-src or default-src, or a wildcard script-src or connect-src" "$(printf '%s\n' "$csp_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-583 Permissive CSP" "No Content-Security-Policy allows unsafe-inline, unsafe-eval or a wildcard script or connect source"
  fi
fi

if [[ -z "$page_files" ]]; then
  if [[ "$paths_ok" -eq 1 ]]; then
    record "SKIP" "P-583 CSP on payment pages" "No checkout, payment or card pages found"
  fi
elif [[ -n "$csp_files" ]]; then
  record "PASS" "P-583 CSP on payment pages" "A Content-Security-Policy is defined in the repository"
else
  record "WARN" "P-583 CSP on payment pages" "Payment pages exist but no Content-Security-Policy is defined anywhere in the repository, so nothing limits or reports a tampered script" "$(printf '%s\n' "$page_files" | head -10 | sed 's/$/:1/' | _pq_show)"
fi

_fin_parse_report "P-583"
