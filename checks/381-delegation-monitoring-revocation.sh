#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-381
name: Treasury Delegation Monitoring and Revocation Readiness
description: For custody and hot-wallet code on EVM chains, looks for two things Binance lacked on 2026-10-29: monitoring that alerts when a treasury address gains code (the 0xef0100 delegation designator), and a documented, tested way to revoke a delegation. Suspending withdrawals did not invalidate the pre-signed delegations, and because the wallets were MPC-controlled there was no single key to sign a revocation: it took until 00:10 UTC on 2026-10-30, nearly four hours after the sweep began.
category: compliance-evidence
severity: high
languages: any
min_tier: free
runtime_class: static-grep
evidence_required: true
version: 1.0.0
added_in: 1.9.0
author_name: Preston-Check Maintainers
author_github: prestoncheck
frameworks: CCSS:9.0, NIST-CSF:2.0:DE.CM, NIST-CSF:2.0:RS.MI, DORA:Art.10, ISO-27001:2022:8.16
cwe: 778
tags: incident-2026,binance-2026,custody-signing,eip-7702
false_positive_rate: medium
performance_class: fast
origin: Binance, 2026-10-29, about $6.3 billion across ten chains, attributed to TraderTraitor (TRM Labs, high confidence). Binance's post-mortem as relayed by press: engineer endpoints compromised in June (infected installer) and September (fake job interview), an internal AI tool used to obtain a deployment token, then 50 pre-signed EIP-7702 authorizations. TRM recommends monitoring Ethereum-compatible treasury wallets for delegations, alerting on any, and keeping a tested, pre-approved method for signing a revocation. An analysis of the incident reports that Binance removed the delegation about four hours after the attack began, by a specialised procedure.
PRESTON_META

echo "P-381: Treasury Delegation Monitoring and Revocation Readiness"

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

CUSTODY_RE='hot[_-]?wallet|treasury|custody|withdrawal[_-]?(service|signer|worker)|signing[_-]?service|key[_-]?manager|fireblocks|bitgo|cobo|copper'
EVM_RE='ethers|viem|web3|go-ethereum|ethereumjs|eth_|erc20|erc-20|evm|ethereum'
MON_RE='0xef0100|ef0100|delegation[A-Za-z_]*(alert|monitor|watch|detect)|(alert|monitor|watch|detect)[A-Za-z_]*delegat|(getCode|get_code|eth_getCode)[^;]*(hot|treasury|wallet)'
REV_RE='revoke[ _-]?(the |a )?delegation|clear[ _-]?(the |a )?delegation|reset[ _-]?(the |a )?delegation|delegation[ _-]?revocation|7702[ _-]?(revoke|revocation|reset|clear)|authorization[^.]{0,40}(zero address|0x0{40}|address\(0\))'

custody="$(_pq_files -i "$CUSTODY_RE" "${_PQ_CODE[@]}" | head -1)"
evm="$(_pq_files -i "$EVM_RE" "${_PQ_CODE[@]}" | head -1)"
if [[ -z "$custody" || -z "$evm" ]]; then
  record "SKIP" "P-381 Delegation monitoring and revocation" "No EVM custody or hot-wallet code found"
else
  mon="$(_pq_files -i "$MON_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | head -1)"
  if [[ -n "$mon" ]]; then
    record "PASS" "P-381 Delegation monitoring" "Monitoring for delegation on treasury addresses is present (${mon#"$SRC"/})"
  else
    record "WARN" "P-381 Delegation monitoring" "EVM custody code with no alert for a treasury address gaining code (the 0xef0100 EIP-7702 designator): a delegation would go unnoticed until funds move"
  fi
  rev="$(_pq_files -i "$REV_RE" "${_PQ_DOCS[@]}" "${_PQ_CODE[@]}" | head -1)"
  if [[ -n "$rev" ]]; then
    record "PASS" "P-381 Delegation revocation procedure" "A way to revoke a delegation is documented or implemented (${rev#"$SRC"/})"
  else
    record "WARN" "P-381 Delegation revocation procedure" "No documented, pre-approved way to revoke an EIP-7702 delegation: with MPC-controlled wallets and no single key, Binance needed nearly four hours to build one"
  fi
fi
