#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-582
name: Webhook Verification That Fails Open
description: Finds webhook handlers whose signature verification can be skipped or satisfied by an attacker. Reports a webhook secret read with an empty default (FAIL when the same file verifies signatures, since an empty HMAC key is a key the attacker knows), verification that only runs when a signature header is present, an algorithm switch whose default or unknown case accepts the request, and handlers that mark a payment paid from a payload field with neither verification nor a re-fetch of the object. Complements P-29 and P-250, which look for the presence of verification but not for ways around it.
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
frameworks: PCI-DSS:4.0:6.2.4, SOC2:TSC-2017:CC6.1, ISO-27001:2022:8.28, NIST-CSF:2.0:PR.DS, OWASP-API:2023:API2, DORA:Art.9, CIS-v8:16.12
cwe: 345, 347, 636
tags: incident-2026,fintech-cloud-api
false_positive_rate: medium
performance_class: fast
origin: CVE-2026-41432 in new-api accepted forged Stripe events because the webhook secret defaulted to an empty string, and a cluster of 2026 webhook-forgery advisories (ToolJet, XenForo, FlexPrice, Super Payments) is reported to show the same class of fail-open verification; the cluster is taken from advisories, not independently reproduced here.
PRESTON_META

echo "P-582: Webhook Verification That Fails Open"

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

# Signature verification calls, in grep (ERE, case-insensitive) and in the awk programs below.
VERIF_RE='constructEvent|verify[A-Za-z_]*signature|signature[A-Za-z_]*verif|validate[A-Za-z_]*signature|hmac|compare_digest|timingSafeEqual|hash_equals|ConstantTimeCompare|X-Hub-Signature|Stripe-Signature|checkSignature|svix|standardwebhooks'

# A webhook secret, signing key or HMAC key whose fallback is the empty string.
EMPTY_RE='(getenv|environ|process\.env|env\.fetch|getOrDefault|getProperty|env\()[^;]*(webhook|signing|hmac|endpoint|callback|stripe|whsec)[A-Za-z0-9_.-]*(secret|key|token)[^;]*(,[[:space:]]*|\|\||\?\?|\?:|[[:space:]]or[[:space:]]+)[[:space:]]*(""|'"''"')|@Value\(.\$\{[^}]*(webhook|signing|hmac|callback|endpoint)[^}:]*(secret|key|token)[^}:]*:\}|(webhook|signing|hmac|callback)[A-Za-z0-9_.-]*(secret|key|token)[A-Za-z0-9_.-]*[[:space:]]*[:=][[:space:]]*(""|'"''"')[[:space:]]*[,;]?[[:space:]]*$|SetDefault\([^)]*(webhook|signing)[^)]*(secret|key)[^)]*,[[:space:]]*""'

# Verification that only runs when a signature header is present: an if-opener on the signature
# (positive test only) with a verification call in the next eight lines.
AWK_WRAP='
function flush(   i, j) {
  for (i = 1; i <= n; i++) {
    s = tolower(L[i])
    if (s !~ /^[ \t]*(\}[ \t]*)?(else[ \t]+)?if[ \t(]/) continue
    if (s !~ /signature|sig_header|sigheader|(^|[^a-z0-9_])sig([^a-z0-9_]|$)/) continue
    if (s ~ /!|not |is none|==|&&|\|\||<|>|empty\(|len\(|null|nil/) continue
    if (s !~ /(\{|:|\))[ \t]*$/) continue
    for (j = i + 1; j <= i + 8 && j <= n; j++)
      if (tolower(L[j]) ~ /verify|hmac|constructevent|compare_digest|timingsafeequal|hash_equals|constanttimecompare|validate[a-z_]*signature|checksignature/) { print F ":" i; break }
  }
  n = 0
}
FNR == 1 { if (n > 0) flush(); F = FILENAME }
{ L[++n] = $0 }
END { if (n > 0) flush() }
'

# An algorithm switch (or if/else chain) whose default or unknown branch accepts the request.
AWK_ALG='
function flush(   i, j, k, a, v, hit) {
  for (i = 1; i <= n; i++) {
    s = tolower(L[i])
    if (s !~ /^[ \t]*(default[ \t]*(:|=>)|case[ \t]+_[ \t]*:|_[ \t]*=>|else[ \t]*(:|\{)|\}[ \t]*else[ \t]*\{)/) continue
    a = 0; v = 0
    for (j = i - 1; j >= 1 && j >= i - 25; j--) {
      k = tolower(L[j])
      if (k ~ /(^|[^a-z0-9])alg(orithm)?([^a-z0-9]|$)/ && k ~ /case|match|switch|==|elif|equals| in /) a = 1
      if (k ~ /sign|verif|hmac|digest/) v = 1
      if (k ~ /^[ \t]*(async[ \t]+)?(def|function|func|fn|public|private|protected|static|class)[ \t]/) break
    }
    if (!a || !v) continue
    hit = 0
    for (j = i; j <= i + 3 && j <= n; j++)
      if (tolower(L[j]) ~ /return[ (]*true|return[ ]+1[ ;]*$|=>[ ]*true|(verified|valid|ok|authentic|isvalid|is_valid|success)[ ]*=[ ]*true/) hit = 1
    if (hit) print F ":" i
  }
  n = 0
}
FNR == 1 { if (n > 0) flush(); F = FILENAME }
{ L[++n] = $0 }
END { if (n > 0) flush() }
'

# A webhook file that sets a paid/succeeded state from a payload field and has neither a signature
# verification nor a call that re-fetches the object from the provider.
AWK_TRUST='
function flush() {
  if (hook && trust && !ver && !refetch) print F ":" trust
  hook = 0; trust = 0; ver = 0; refetch = 0
}
FNR == 1 { if (F != "") flush(); F = FILENAME }
{
  s = tolower($0)
  if (s ~ /webhook/) hook = 1
  if (!trust && s ~ /(status|state)[a-z_]*[^;]*["\047](paid|succeeded|completed|success|settled|approved|captured|confirmed)["\047]/ && s ~ /event|payload|body|data|req|request|json|params|notification/) trust = FNR
  if (s ~ /constructevent|verify[a-z_]*signature|signature[a-z_]*verif|validate[a-z_]*signature|hmac|compare_digest|timingsafeequal|hash_equals|constanttimecompare|x-hub-signature|stripe-signature|checksignature|svix|standardwebhooks/) ver = 1
  if (s ~ /retrieve|fetch[a-z_]*(payment|transaction|order|charge|intent)|get_?payment|payments?[.]get|paymentintents|requests[.]get|axios[.]get|http[.]get|get_?transaction|verify_?transaction/) refetch = 1
}
END { if (F != "") flush() }
'

hook_files="$(_pq_files -i 'webhook' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}")"
if [[ -z "$hook_files" ]]; then
  record "SKIP" "P-582 Webhook fail-open" "No webhook handling found"
else
  code_hook_files="$(_pq_files -i 'webhook' "${_PQ_CODE[@]}")"
  verif_files="$(_pq_files -i "$VERIF_RE" "${_PQ_CODE[@]}")"

  # 1. Empty default secret: FAIL when the same file verifies signatures, WARN otherwise.
  empty_hits="$(_pq_scan -i "$EMPTY_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}")"
  if [[ -n "$empty_hits" ]]; then
    same_file="$(printf '%s\n' "$empty_hits" | _fin_keep_listed "$verif_files")"
    _fin_site_end "$verif_files"
    cnt=$(printf '%s\n' "$empty_hits" | wc -l | tr -d ' ')
    if [[ -n "$same_file" ]]; then
      record "FAIL" "P-582 Webhook secret default" "$cnt webhook secret(s) fall back to an empty string, and a file that verifies signatures is among them: an empty HMAC key is a key the attacker knows" "$(printf '%s\n%s\n' "$same_file" "$empty_hits" | _pq_show)"
    else
      record "WARN" "P-582 Webhook secret default" "$cnt webhook secret(s) fall back to an empty string: an unset secret must stop the service, not disable verification" "$(printf '%s\n' "$empty_hits" | _pq_show)"
    fi
  else
    record "PASS" "P-582 Webhook secret default" "No webhook secret falls back to an empty string"
  fi

  # 2-4 need code files only.
  if [[ -z "$code_hook_files" ]]; then
    record "SKIP" "P-582 Signature check skipped without header" "No webhook handling in source code"
  else
    wrap_files="$(_pq_files -i 'signature|sig_header|sigHeader|sig' "${_PQ_CODE[@]}")"
    wrap_hits=""
    _FIN_SITE_OK=1
    if [[ -n "$wrap_files" ]]; then
      _fin_awk wrap_hits "$wrap_files" "$AWK_WRAP"
    fi
    if [[ -n "$wrap_hits" ]]; then
      cnt=$(printf '%s\n' "$wrap_hits" | wc -l | tr -d ' ')
      record "WARN" "P-582 Signature check skipped without header" "$cnt webhook handler(s) verify the signature only when a signature header is present, so a request without one is never checked" "$(printf '%s\n' "$wrap_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
      record "PASS" "P-582 Signature check skipped without header" "No handler makes verification conditional on the presence of the signature header"
    fi

    alg_files="$(_pq_files -i 'alg' "${_PQ_CODE[@]}")"
    alg_hits=""
    _FIN_SITE_OK=1
    if [[ -n "$alg_files" ]]; then
      _fin_awk alg_hits "$alg_files" "$AWK_ALG"
    fi
    if [[ -n "$alg_hits" ]]; then
      cnt=$(printf '%s\n' "$alg_hits" | wc -l | tr -d ' ')
      record "WARN" "P-582 Algorithm fallback accepts" "$cnt signature algorithm switch(es) accept the request in the default or unknown case" "$(printf '%s\n' "$alg_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
      record "PASS" "P-582 Algorithm fallback accepts" "No signature algorithm switch accepts an unknown algorithm"
    fi

    _fin_awk trust_hits "$code_hook_files" "$AWK_TRUST"
    if [[ -n "$trust_hits" ]]; then
      cnt=$(printf '%s\n' "$trust_hits" | wc -l | tr -d ' ')
      record "WARN" "P-582 Payload trusted without re-fetch" "$cnt webhook handler(s) set a paid or succeeded state from a payload field with neither signature verification nor a re-fetch of the object from the provider" "$(printf '%s\n' "$trust_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
      record "PASS" "P-582 Payload trusted without re-fetch" "Every webhook handler that sets a paid state verifies the signature or re-fetches the object"
    fi
  fi
fi

_fin_parse_report "P-582"
