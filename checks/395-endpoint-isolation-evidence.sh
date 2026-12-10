#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-395
name: Developer Endpoint Isolation and Untrusted-Code Policy
description: For custody and signing codebases, looks for documented controls that separate engineers' everyday machines from the path into signing infrastructure: privileged-access workstations or jump hosts, just-in-time and break-glass access, device trust or EDR, and a policy for running untrusted code such as take-home assignments. Binance, CoinDCX, Humanity and Drift were all entered through an engineer's endpoint, by fake job interviews, part-time job lures, phishing or a trojanised tool.
category: compliance-evidence
severity: medium
languages: any
min_tier: free
runtime_class: static-grep
evidence_required: true
version: 1.0.0
added_in: 1.9.0
author_name: Preston-Check Maintainers
author_github: prestoncheck
frameworks: CCSS:9.0, NIST-CSF:2.0:PR.AA, NIST-CSF:2.0:PR.AT, ISO-27001:2022:8.1, DORA:Art.9, SOC2:TSC-2017:CC6.1
cwe: 1327
tags: incident-2026,binance-2026,custody-signing
false_positive_rate: high
performance_class: fast
origin: Binance, 2026-10-29, about $6.3 billion across ten chains, attributed to TraderTraitor (TRM Labs, high confidence). Binance's post-mortem as relayed by press: engineer endpoints compromised in June (infected installer) and September (fake job interview), an internal AI tool used to obtain a deployment token, then 50 pre-signed EIP-7702 authorizations. CoinDCX (2025-07, about $44M): an engineer took a part-time job lure and used his work laptop (police statement, reported). Evidence is looked for in repository documentation, so a policy kept in a wiki will not be seen.
PRESTON_META

echo "P-395: Developer Endpoint Isolation and Untrusted-Code Policy"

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

CUSTODY_RE='hot[_-]?wallet|treasury|custody|signing[_-]?service|key[_-]?manager|withdrawal[_-]?(service|signer)|fireblocks|bitgo|mpc'
CONTROL_RE='privileged[ -]access workstation|(^|[^A-Za-z])PAW([^A-Za-z]|$)|jump host|bastion|just[- ]in[- ]time|(^|[^A-Za-z])JIT([^A-Za-z]|$)|break[- ]glass|device trust|(^|[^A-Za-z])EDR([^A-Za-z]|$)|separate (device|laptop|workstation|machine)|dedicated (device|laptop|workstation)'
UNTRUSTED_RE='take-home|coding (assignment|challenge|test)|untrusted (code|repo|repositor)|interview (task|assignment|repo)|sandbox(ed)? (vm|environment|machine)|disposable (vm|environment)'

custody="$(_pq_files -i "$CUSTODY_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | head -1)"
if [[ -z "$custody" ]]; then
  record "SKIP" "P-395 Developer endpoint isolation" "No custody or signing code found"
else
  ctl="$(_pq_files -i "$CONTROL_RE" "${_PQ_DOCS[@]}" | head -1)"
  unt="$(_pq_files -i "$UNTRUSTED_RE" "${_PQ_DOCS[@]}" | head -1)"
  if [[ -n "$ctl" ]]; then
    record "PASS" "P-395 Endpoint isolation controls" "Privileged-access or just-in-time controls are documented (${ctl#"$SRC"/})"
  else
    record "WARN" "P-395 Endpoint isolation controls" "Custody code with no documented separation of engineers' endpoints from signing infrastructure (privileged-access workstations, jump hosts, just-in-time access, device trust)"
  fi
  if [[ -n "$unt" ]]; then
    record "PASS" "P-395 Untrusted-code policy" "A policy for untrusted code and assignments is documented (${unt#"$SRC"/})"
  else
    record "WARN" "P-395 Untrusted-code policy" "No documented policy for running untrusted code (take-home assignments, interview repositories, unsolicited tools) away from machines that reach signing infrastructure"
  fi
fi
