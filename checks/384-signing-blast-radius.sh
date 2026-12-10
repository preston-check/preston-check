#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-384
name: Signing Blast Radius: One Signer, Many Chains
description: Looks at signing configuration for one credential, key or signer endpoint serving four or more chains. Binance's single compromise yielded valid signatures on ten blockchains within about thirty minutes because signing infrastructure and approval paths were not separated by chain and wallet tier. TRM recommends separating signing infrastructure and approval paths by chain and by wallet tier.
category: infra-scan
severity: medium
languages: any
min_tier: free
runtime_class: static-grep
evidence_required: false
version: 1.0.0
added_in: 1.9.0
author_name: Preston-Check Maintainers
author_github: prestoncheck
frameworks: CCSS:9.0, NIST-CSF:2.0:PR.AA, NIST-CSF:2.0:PR.IR, ISO-27001:2022:8.20
cwe: 653
tags: incident-2026,binance-2026,custody-signing
false_positive_rate: high
performance_class: fast
origin: Binance, 2026-10-29, about $6.3 billion across ten chains, attributed to TraderTraitor (TRM Labs, high confidence). Binance's post-mortem as relayed by press: engineer endpoints compromised in June (infected installer) and September (fake job interview), an internal AI tool used to obtain a deployment token, then 50 pre-signed EIP-7702 authorizations. TRM's assessment: the most likely explanation is that the attacker could make the hot-wallet signing system sign transactions of its choosing across chains, and recommends separating signing infrastructure and approval paths by chain and wallet tier.
PRESTON_META

echo "P-384: Signing Blast Radius: One Signer, Many Chains"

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

CHAINS='ethereum bitcoin tron solana xrp ripple arbitrum optimism avalanche polygon base bsc bnb ton cardano near aptos sui litecoin dogecoin'
SIGN_RE='signer|signing|key[_-]?id|kms|mpc|vault|wallet[_-]?id'
KEYREF_RE='(key[_-]?id|kms[_-]?key[_-]?(id|arn)?|signer[_-]?(url|endpoint|id)|vault[_-]?path|wallet[_-]?id)[[:space:]]*[:=]'

cands="$(_pq_files -i "$SIGN_RE" "${_PQ_CONF[@]}")"
total=0; shared=""
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  nch=0
  for c in $CHAINS; do
    grep -qiE "(^|[^A-Za-z])${c}([^A-Za-z]|$)" "$f" 2>/dev/null && nch=$((nch + 1))
  done
  [[ "$nch" -ge 4 ]] || continue
  total=$((total + 1))
  nkeys=$(grep -iE "$KEYREF_RE" "$f" 2>/dev/null | sed -E 's/^[^:=]*[:=][[:space:]]*//; s/["'"'"' ,]//g' | sort -u | grep -c -v '^$' | tr -d ' ')
  if [[ "${nkeys:-0}" -le 1 ]]; then
    shared="${shared}$(grep -HniE -e "$KEYREF_RE" -- "$f" 2>/dev/null | head -1 | cut -d: -f1,2)"$'\n'
    [[ "${nkeys:-0}" -eq 0 ]] && shared="${shared}${f}:1"$'\n'
  fi
done <<< "$cands"
shared="$(printf '%s' "$shared" | grep -v '^$' | sort -u || true)"
if [[ "$total" -eq 0 ]]; then
  record "SKIP" "P-384 Signing blast radius" "No signing configuration spanning four or more chains found"
elif [[ -n "$shared" ]]; then
  n=$(printf '%s\n' "$shared" | wc -l | tr -d ' ')
  record "WARN" "P-384 Signing blast radius" "$n signing config(s) serve four or more chains from at most one key or signer endpoint: one compromise signs on every chain" "$(printf '%s\n' "$shared" | _pq_show)"
else
  record "PASS" "P-384 Signing blast radius" "$total multi-chain signing config(s), each with separate keys or signers per chain"
fi
