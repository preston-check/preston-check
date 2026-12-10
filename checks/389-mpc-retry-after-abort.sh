#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-389
name: MPC Signing Retried After an Abort
description: Finds threshold-signing (MPC/TSS) code that retries a signing session in a loop without handling the library's abort or blame signal. ChainSecurity showed (2026-10, Vultisig, no loss) that one compromised signer can recover the full key when the application retries signing after the library has flagged a critical abort: each retry leaks a little more. MPC protects against single-device key theft, not against a protocol driven past its abort condition.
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
frameworks: CCSS:9.0, NIST-CSF:2.0:PR.DS, ISO-27001:2022:8.24
cwe: 697
tags: incident-2026,custody-signing
false_positive_rate: high
performance_class: fast
origin: ChainSecurity, 2026-10-21, 'Please try again': selective-abort attacks on MPC wallets; one compromised signer recovered the key because the app retried after the library's critical-abort signal (Vultisig; no loss; reported by the researchers).
PRESTON_META

echo "P-389: MPC Signing Retried After an Abort"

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

MPC_RE='tss-lib|tss_lib|multi-party-sig|multi-party-ecdsa|cb-mpc|dkls|CGGMP|GG18|GG20|GG26|(^|[^A-Za-z0-9_])frost([^A-Za-z0-9_]|$)|keysign|KeySign|threshold[_-]?sign|BlameNodes'
RETRY_RE='(retry|retries|backoff|attempt)|for[[:space:]]+(attempt|retry|i)[^{;]*(<|<=)[[:space:]]*(max|MAX|[0-9]+)|\.retry\(|withRetry'
ABORT_RE='abort|blame|identifiable|malicious|AbortError|ErrCritical|critical[_-]?error|do not retry|don.t retry|no[_-]?retry|fresh (session|key)|reshare|refresh[_-]?shares'

files="$(_pq_files -i "$MPC_RE" "${_PQ_CODE[@]}")"
total=0; bad=""
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  total=$((total + 1))
  if grep -qiE "$RETRY_RE" "$f" 2>/dev/null && ! grep -qiE "$ABORT_RE" "$f" 2>/dev/null; then
    bad="${bad}$(grep -HniE "$RETRY_RE" "$f" 2>/dev/null | head -2)"$'\n'
  fi
done <<< "$files"
bad="$(printf '%s' "$bad" | grep -v '^$' || true)"
if [[ "$total" -eq 0 ]]; then
  record "SKIP" "P-389 MPC retry after abort" "No MPC or threshold-signing code found"
elif [[ -n "$bad" ]]; then
  n=$(printf '%s\n' "$bad" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
  record "WARN" "P-389 MPC retry after abort" "$n MPC signing file(s) retry a session with no handling of the library's abort or blame signal: a malicious participant can extract key material across retries" "$(printf '%s\n' "$bad" | _pq_show)"
else
  record "PASS" "P-389 MPC retry after abort" "$total MPC signing file(s); none retry without abort or blame handling"
fi
