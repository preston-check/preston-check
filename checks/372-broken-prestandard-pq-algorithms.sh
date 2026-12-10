#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-372
name: Broken and Pre-Standard PQ Algorithms
description: Finds post-quantum algorithms that are broken or superseded. SIKE/SIDH and Rainbow were broken in 2022 on ordinary computers and are a hard failure wherever they appear. Round-3 Kyber, Dilithium and SPHINCS+ identifiers, and the X25519Kyber768Draft00 hybrid, are not wire-compatible with the final FIPS 203, 204 and 205 algorithms, and early Kyber implementations carried the KyberSlash timing flaw.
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
frameworks: NIST-FIPS:203, NIST-FIPS:204, NIST-FIPS:205, NIST-CSF:2.0:PR.DS, CNSA:2.0
cwe: 327
tags: pqc
false_positive_rate: low
performance_class: fast
origin: Castryck and Decru recovered a SIKE key in about an hour on one core (July 2022), and Beullens broke Rainbow's level-I parameters on a laptop (February 2022). ML-KEM is not wire-compatible with round-3 Kyber, which changed in the final standard, and KyberSlash (December 2023) was a timing leak in many early Kyber implementations.
PRESTON_META

echo "P-372: Broken and Pre-Standard PQ Algorithms"

# --- pqc-common:begin (byte-identical in every P-361..P-378 check; tests/lib/test_pqc_checks.sh enforces it)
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
# --- pqc-common:end

BROKEN_RE='SIKEp(434|503|610|751)|SIKE_p[0-9]|OQS_KEM_alg_sike|pqcrypto[-_]sike|(^|[^A-Za-z0-9])SIDH([^A-Za-z0-9]|$)|Rainbow[-_]?(I|III|V)([ac])?([^A-Za-z]|$)|OQS_SIG_alg_rainbow|pqcrypto[-_]rainbow'
PRESTD_RE='crystals[-_ ]?kyber|crystals[-_ ]?dilithium|pqc[-_]?kyber|pqcrypto[-_](kyber|dilithium)|X25519Kyber768Draft00|Kyber(512|768|1024)([^A-Za-z0-9]|$)|Dilithium[235]([^0-9]|$)|OQS_(KEM|SIG)_alg_(kyber|dilithium)|SPHINCS\+|sphincs[-+_]?(sha2|shake)[-_]?[0-9]+[sf]|NewHope'
FINAL_RE='ML[-_ ]?KEM|MLKEM|ML[-_ ]?DSA|MLDSA|SLH[-_ ]?DSA|SLHDSA'

emitted=0

broken="$(_pq_scan "$BROKEN_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" "${_PQ_DEPS[@]}")"
if [[ -n "$broken" ]]; then
  emitted=1
  n=$(printf '%s\n' "$broken" | wc -l | tr -d ' ')
  record "FAIL" "P-372 Broken PQ algorithms" "$n reference(s) to SIKE/SIDH or Rainbow, which were broken on classical computers in 2022: remove them" "$(printf '%s\n' "$broken" | _pq_show)"
fi

prestd="$(_pq_scan -i "$PRESTD_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" "${_PQ_DEPS[@]}")"
if [[ -n "$prestd" ]]; then
  emitted=1
  n=$(printf '%s\n' "$prestd" | wc -l | tr -d ' ')
  record "WARN" "P-372 Pre-standard PQ algorithms" "$n round-3 Kyber/Dilithium/SPHINCS+ or draft-hybrid identifier(s): not interoperable with FIPS 203/204/205, and early Kyber builds had the KyberSlash timing leak" "$(printf '%s\n' "$prestd" | _pq_show)"
fi

if [[ "$emitted" -eq 0 ]]; then
  final="$(_pq_files -i "$FINAL_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" "${_PQ_DEPS[@]}" | head -1)"
  if [[ -n "$final" ]]; then
    record "PASS" "P-372 PQ algorithm names" "Only final FIPS 203/204/205 algorithm names are in use (${final#"$SRC"/})"
  else
    record "SKIP" "P-372 PQ algorithm names" "No post-quantum algorithms referenced"
  fi
fi
