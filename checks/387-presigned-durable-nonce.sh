#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-387
name: Pre-Signed and Durable-Nonce Transactions
description: Finds Solana durable-nonce usage and pre-signed transaction or authorization stores that show no expiry, deadline or revocation. A durable-nonce transaction never expires, so a signature obtained once is a dormant approval. Drift (2026-04) lost about $285M after a six-month social-engineering operation collected multisig approvals as durable-nonce pre-signed transactions, and Binance's 50 pre-signed EIP-7702 authorizations covered consecutive nonces so one would still be valid.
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
frameworks: CCSS:9.0, OWASP-SC-Top-10:2025, NIST-CSF:2.0:PR.AA, ISO-27001:2022:8.2
cwe: 613
tags: incident-2026,binance-2026,custody-signing
false_positive_rate: medium
performance_class: fast
origin: Drift, 2026-04-01, about $280-285M: durable-nonce pre-signed transactions from two signers, executed after a migration to a 2-of-5 multisig with no timelock (Drift post-mortem as reported by Chainalysis and The Block). Binance, 2026-10-29, about $6.3 billion across ten chains, attributed to TraderTraitor (TRM Labs, high confidence). Binance's post-mortem as relayed by press: engineer endpoints compromised in June (infected installer) and September (fake job interview), an internal AI tool used to obtain a deployment token, then 50 pre-signed EIP-7702 authorizations. 
PRESTON_META

echo "P-387: Pre-Signed and Durable-Nonce Transactions"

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

SURF_RE='durable[ _-]?nonce|AdvanceNonce|advanceNonce|nonceAdvance|nonceInitialize|NonceAccount|nonce_account|pre[-_ ]?signed|presigned'
EXPIRY_RE='expir(y|es|ation)|validUntil|valid_until|deadline|maxAge|max_age|ttl|revoke|invalidate|nonce[A-Za-z_]*(consume|invalid|burn)|cancel'

files="$(_pq_files -i "$SURF_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}")"
total=0; bad=""
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  total=$((total + 1))
  grep -qiE "$EXPIRY_RE" "$f" 2>/dev/null || bad="${bad}$(grep -HniE "$SURF_RE" "$f" 2>/dev/null | head -2)"$'\n'
done <<< "$files"
bad="$(printf '%s' "$bad" | grep -v '^$' || true)"
if [[ "$total" -eq 0 ]]; then
  record "SKIP" "P-387 Pre-signed and durable-nonce transactions" "No durable-nonce or pre-signed transaction handling found"
elif [[ -n "$bad" ]]; then
  n=$(printf '%s\n' "$bad" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
  record "WARN" "P-387 Pre-signed and durable-nonce transactions" "$n file(s) handle durable-nonce or pre-signed transactions with no expiry, deadline or revocation: each signature is a dormant approval" "$(printf '%s\n' "$bad" | _pq_show)"
else
  record "PASS" "P-387 Pre-signed and durable-nonce transactions" "$total file(s) handle them and show an expiry or revocation"
fi
