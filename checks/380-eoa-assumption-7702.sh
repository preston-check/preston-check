#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-380
name: EOA-Only Assumptions Broken by EIP-7702
description: Finds code that treats 'has no code' or 'msg.sender equals tx.origin' as proof that an address is a plain externally owned account, which EIP-7702 breaks: a delegated account carries a 23-byte code designator (0xef0100 followed by the delegate address) and can run contract logic. Anti-contract guards (extcodesize, code.length, isContract, tx.origin comparisons) and off-chain 'is EOA' checks that compare eth_getCode to 0x no longer mean what they say.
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
frameworks: OWASP-SC-Top-10:2025, CCSS:9.0, NIST-CSF:2.0:PR.DS
cwe: 345
tags: incident-2026,binance-2026,custody-signing,eip-7702
false_positive_rate: high
performance_class: fast
origin: EIP-7702 (Pectra, 2025) lets an EOA delegate to contract code. Binance's October 2026 theft executed through delegation on hot wallets (TRM Labs; Binance post-mortem as relayed by press). Guards written before 7702 assume an account with code is a contract and one without is an EOA.
PRESTON_META

echo "P-380: EOA-Only Assumptions Broken by EIP-7702"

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

GATE_RE='(require|if|assert)[[:space:]]*\([^;{]*(msg\.sender[[:space:]]*==[[:space:]]*tx\.origin|tx\.origin[[:space:]]*==[[:space:]]*msg\.sender|isContract[[:space:]]*\(|extcodesize|\.code\.length[[:space:]]*(==|>)[[:space:]]*0)|(^|[^A-Za-z0-9_])(onlyEOA|notContract|noContracts|onlyExternallyOwned)([^A-Za-z0-9_]|$)'
OFFCHAIN_RE='(getCode|get_code|eth_getCode)[^;]*(==|===|!=|!==)[[:space:]]*["'"'"']0x["'"'"']|(^|[^A-Za-z0-9_])(isEOA|is_eoa|isExternallyOwnedAccount)([^A-Za-z0-9_]|$)'

onchain="$(_pq_scan "$GATE_RE" --include='*.sol' --include='*.vy')"
offchain="$(_pq_scan -i "$OFFCHAIN_RE" "${_PQ_CODE[@]}")"
has_evm="$(_pq_files 'pragma[[:space:]]+solidity|ethers|viem|web3|go-ethereum|eth_getCode' "${_PQ_CODE[@]}" | head -1)"
if [[ -z "$onchain" && -z "$offchain" ]]; then
  if [[ -n "$has_evm" ]]; then
    record "PASS" "P-380 EOA-only assumptions" "No anti-contract guard or 'is EOA' check found"
  else
    record "SKIP" "P-380 EOA-only assumptions" "No EVM code found"
  fi
else
  if [[ -n "$onchain" ]]; then
    n=$(printf '%s\n' "$onchain" | wc -l | tr -d ' ')
    record "WARN" "P-380 On-chain EOA guards" "$n guard(s) rely on tx.origin, extcodesize, code.length or isContract to exclude contracts: a 7702-delegated account passes as an EOA while running contract code" "$(printf '%s\n' "$onchain" | _pq_show)"
  fi
  if [[ -n "$offchain" ]]; then
    n=$(printf '%s\n' "$offchain" | wc -l | tr -d ' ')
    record "WARN" "P-380 Off-chain EOA checks" "$n check(s) decide an address is an EOA because eth_getCode returned 0x: a delegated account has the 0xef0100 designator as code" "$(printf '%s\n' "$offchain" | _pq_show)"
  fi
fi
