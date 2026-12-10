#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-584
name: Non-Production Environment Bridged to Production
description: Finds infrastructure and configuration where a staging, UAT, QA, dev or sandbox environment can reach production. Reports peering, transit-gateway, VPN and interconnect resources that name both a non-production and a production environment; non-production resources that reference production VPCs, subnets, modules, variables or secrets; configuration files for a non-production environment that point at production hostnames, databases, buckets or secret paths; and non-production security groups and load balancers that accept ingress from 0.0.0.0/0. Terraform and CloudFormation YAML are parsed by resource; other configuration files are judged by path.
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
frameworks: PCI-DSS:4.0:6.5.3, PCI-DSS:4.0:6.5.4, PCI-DSS:4.0:1.4.1, SOC2:TSC-2017:CC6.6, ISO-27001:2022:8.31, ISO-27001:2022:8.22, NIST-CSF:2.0:PR.IR, DORA:Art.9, CIS-v8:12.2
cwe: 653, 668
tags: incident-2026,fintech-cloud-api
false_positive_rate: medium
performance_class: fast
origin: CRAFTY FALCON, reported in October and November 2026 as AI-agent intrusions against Indian financial institutions and Korean banks, is said to have entered through exposed UAT and staging environments that bridged to production (CERT-In advisory CIAD-2026-0058); the attribution and the victim counts are unconfirmed.
PRESTON_META

echo "P-584: Non-Production Environment Bridged to Production"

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

# One pass per file. Output lines are tagged: B (non-production bridged to production), X (a
# non-production configuration file that points at production), O (non-production ingress from
# anywhere), S (the file belongs to a non-production environment, so the check applies).
#
# Environment names are read from the path and from resource labels, with camelCase split so that
# StagingToProdPeering reads as staging_to_prod_peering. "non-prod" and "pre-prod" are removed before
# looking for "prod", and comment lines are ignored.
AWK_NP='
function toks(x) { while (match(x, /[a-z0-9][A-Z]/)) x = substr(x, 1, RSTART) "_" substr(x, RSTART + 1); return tolower(x) }
function clean(x) { gsub(/(non|pre|not)[-_ ]?prod(uction)?/, "", x); return x }
function prodline(raw,   s) {
  if (raw ~ /^[ \t]*(#|\/\/)/) return 0
  s = clean(toks(raw))
  if (s ~ /^[ \t]*"?(environment|env|stage|tier|description|name)"?[ \t]*[:=]/) return 0
  if (s ~ REFRE) return 1
  if (s ~ PRRE && s ~ /:\/\/|arn:|host|endpoint|secret|password|dsn|database|db_|bucket|queue|topic|key_id/) return 1
  return 0
}
function flush(   i, b, ns, ss, se, sh, bt, lt, bnp, k, alltok, sec, s, t, surf) {
  ns = 0
  if (nb == 0 || bs[1] > 1) { ns = 1; ss[1] = 1; se[1] = (nb == 0 ? n : bs[1] - 1); sh[1] = 0 }
  for (b = 1; b <= nb; b++) { ns++; ss[ns] = bs[b]; se[ns] = (b < nb ? bs[b + 1] - 1 : n); sh[ns] = 1 }
  surf = fnp
  for (i = 1; i <= ns; i++) {
    bt = ""; lt = ""; alltok = ""
    for (k = ss[i]; k <= se[i]; k++) {
      s = L[k]
      if (sh[i] && k == ss[i]) {
        lt = toks(s)
        if (s ~ /^(resource|data)[ \t]+"/) { t = s; sub(/^[a-z]+[ \t]+"/, "", t); sub(/".*$/, "", t); bt = tolower(t) }
        else if (s ~ /^module[ \t]+"/) bt = "module"
      } else if (bt == "" && s ~ /^[ \t]*Type:[ \t]*/) { t = s; sub(/^[ \t]*Type:[ \t]*/, "", t); bt = tolower(t) }
      if (k > ss[i] && s ~ /^[ \t]*"?(name|Name|environment|env|stage)"?[ \t]*[:=]/) lt = lt " " toks(s)
    }
    if (bt ~ PEER) for (k = ss[i]; k <= se[i]; k++) alltok = alltok " " toks(L[k])
    bnp = (sh[i] && lt ~ NPRE && clean(lt) !~ PRRE)
    if (bnp) surf = 1
    if (bt ~ PEER && alltok ~ NPRE && clean(alltok) ~ PRRE) print "B " F ":" ss[i]
    else if (bnp && !fnp) { for (k = ss[i] + 1; k <= se[i]; k++) if (prodline(L[k])) print "B " F ":" k }
    sec = (bt ~ /egress/) ? "e" : ((bt ~ /ingress/) ? "i" : "")
    for (k = ss[i]; k <= se[i]; k++) {
      s = tolower(L[k])
      if (s ~ /^[ \t]*"?(egress|securitygroupegress)"?[ \t]*[:={\[]/ || s ~ /type[ \t]*[:=][ \t]*"?egress/) sec = "e"
      else if (s ~ /^[ \t]*"?(ingress|securitygroupingress)"?[ \t]*[:={\[]/ || s ~ /type[ \t]*[:=][ \t]*"?ingress/) sec = "i"
      if ((fnp || bnp) && sec != "e" && s ~ /(0[.]0[.]0[.]0\/0|::\/0)/ && (bt == "" || bt ~ ING)) print "O " F ":" k
    }
  }
  if (fnp) for (k = 1; k <= n; k++) if (prodline(L[k])) print "X " F ":" k
  if (surf) print "S " F
  n = 0; nb = 0; inres = 0
}
BEGIN {
  NPRE = "(^|[^a-z0-9])(staging|stage|stg|uat|qa|dev|development|sandbox|test|testing|preprod|pre[-_]prod|nonprod|non[-_]prod)([^a-z0-9]|$)"
  PRRE = "(^|[^a-z0-9])(prod|production|prd)([^a-z0-9]|$)"
  REFRE = "(aws_[a-z0-9_]+|azurerm_[a-z0-9_]+|google_[a-z0-9_]+|module|var|data|local)[.][a-z0-9_.-]*[._-]?(prod|production|prd)([^a-z0-9]|$)"
  PEER = "peering|transit_?gateway|(^|[^a-z])tgw([^a-z]|$)|vpn|interconnect|private_?link|endpoint_?service"
  ING = "security_?group|network_?acl|firewall|load_?balancer|(^|[^a-z])e?lb(v2)?([^a-z]|$)|ingress"
}
FNR == 1 {
  if (n > 0) flush()
  F = FILENAME; r = FILENAME; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1)
  r = toks(r); fnp = (r ~ NPRE && r !~ PRRE); n = 0; nb = 0; inres = 0
}
{
  L[++n] = $0
  if ($0 ~ /^(resource|module|data)[ \t]+"/) { nb++; bs[nb] = n }
  else if ($0 ~ /^Resources:/) inres = 1
  else if ($0 ~ /^[A-Za-z]/) inres = 0
  else if (inres && $0 ~ /^  [A-Za-z0-9_]+:[ \t]*$/) { nb++; bs[nb] = n }
}
END { if (n > 0) flush() }
'

NP_FILES_RE='(^|[^A-Za-z0-9])(staging|stage|stg|uat|qa|dev|development|sandbox|preprod|nonprod)([^A-Za-z0-9]|$)|[a-z](Staging|Stage|Uat|UAT|Sandbox|Dev|QA)([^a-z]|$)'
_P584_IAC=(--include='*.tf' --include='*.tfvars' --include='*.hcl' --include='*.yml' --include='*.yaml' --include='*.template')
_P584_INC=(--include='*.tf' --include='*.tfvars' --include='*.hcl' --include='*.yml' --include='*.yaml' --include='*.template' --include='*.json' --include='*.toml' --include='*.properties' --include='*.ini' --include='*.conf' --include='*.env' --include='.env.*')

_FIN_SITE_OK=1
np_files="$( { _pq_files '.' "${_P584_INC[@]}" | PFX="$SRC/" _fin_filter '{ r = $0; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1); if (tolower(r) ~ /(^|[^a-z0-9])(staging|stage|stg|uat|qa|dev|development|sandbox|test|testing|preprod|nonprod)([^a-z0-9]|$)/) print $0 }'; _pq_files "$NP_FILES_RE" "${_P584_IAC[@]}"; } | LC_ALL=C sort -u )"
_fin_site_end "$SRC"
np_ok="$_FIN_SITE_OK"

if [[ -z "$np_files" ]]; then
  if [[ "$np_ok" -eq 1 ]]; then
    record "SKIP" "P-584 Non-prod bridged to prod" "No non-production environment definitions found"
  fi
else
  np_out=""; _fin_awk np_out "$np_files" "$AWK_NP"
  if ! grep -q '^S ' <<< "$np_out"; then
    if [[ "$_FIN_SITE_OK" -eq 1 && "$np_ok" -eq 1 ]]; then
      record "SKIP" "P-584 Non-prod bridged to prod" "No non-production environment definitions found"
    fi
  else
    bridge_hits="$(printf '%s\n' "$np_out" | sed -n 's/^B //p')"
    cfg_hits="$(printf '%s\n' "$np_out" | sed -n 's/^X //p')"
    open_hits="$(printf '%s\n' "$np_out" | sed -n 's/^O //p')"

    if [[ -n "$bridge_hits" ]]; then
      cnt=$(printf '%s\n' "$bridge_hits" | wc -l | tr -d ' ')
      record "WARN" "P-584 Non-prod bridged to prod" "$cnt peering link(s) or non-production resource(s) reach production: a network link, VPC, subnet, module, variable or secret of production is referenced from a non-production environment" "$(printf '%s\n' "$bridge_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 && "$np_ok" -eq 1 ]]; then
      record "PASS" "P-584 Non-prod bridged to prod" "No non-production resource peers with or references production"
    fi
    if [[ -n "$cfg_hits" ]]; then
      cnt=$(printf '%s\n' "$cfg_hits" | wc -l | tr -d ' ')
      record "WARN" "P-584 Non-prod uses prod endpoints" "$cnt line(s) in non-production configuration point at a production host, database, bucket, queue or secret" "$(printf '%s\n' "$cfg_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 && "$np_ok" -eq 1 ]]; then
      record "PASS" "P-584 Non-prod uses prod endpoints" "No non-production configuration points at production endpoints or secrets"
    fi
    if [[ -n "$open_hits" ]]; then
      cnt=$(printf '%s\n' "$open_hits" | wc -l | tr -d ' ')
      record "WARN" "P-584 Non-prod exposed to the internet" "$cnt non-production ingress rule(s) accept traffic from 0.0.0.0/0 or ::/0" "$(printf '%s\n' "$open_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 && "$np_ok" -eq 1 ]]; then
      record "PASS" "P-584 Non-prod exposed to the internet" "No non-production ingress rule accepts traffic from anywhere"
    fi
  fi
fi

_fin_parse_report "P-584"
