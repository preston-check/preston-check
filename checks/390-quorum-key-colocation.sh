#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-390
name: Quorum Keys Co-Located
description: Finds configuration and scripts that hold two or more owner, signer or admin keys of one quorum in the same file, and keystore files for several signers in one directory. A threshold only protects anything if the keys fail independently. Humanity Protocol (2026-06, $36M) lost seven admin and Safe-owner keys, 3 of 6 on Ethereum and 3 of 5 on BSC, because all had been backed up to one director's laptop, which was phished: one machine met both thresholds.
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
frameworks: CCSS:9.0, NIST-CSF:2.0:PR.AA, ISO-27001:2022:8.2, SOC2:TSC-2017:CC6.1
cwe: 321
tags: incident-2026,custody-signing
false_positive_rate: medium
performance_class: fast
origin: Humanity Protocol, 2026-06-08, about $36M: seven admin and Safe-owner keys (3 of 6 on Ethereum, 3 of 5 on BSC) were backed up to one director's laptop, which was phished; the attacker met both thresholds and minted tokens on BSC (founder statement, reported by CoinDesk).
PRESTON_META

echo "P-390: Quorum Keys Co-Located"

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

OWNER_RE='(OWNER|SIGNER|ADMIN|GUARDIAN|VALIDATOR|COSIGNER)[_-]?[0-9A-Za-z]*[_-]?(PRIVATE[_-]?KEY|KEYSTORE|MNEMONIC|SEED|SECRET|KEY)'

files="$(_pq_files -i "$OWNER_RE" --include='.env' --include='.env.*' "${_PQ_CONF[@]}" "${_PQ_CODE[@]}")"
total=0; shared=""
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  total=$((total + 1))
  owner_count=$(grep -ioE "$OWNER_RE" "$f" 2>/dev/null | tr '[:lower:]' '[:upper:]' | sort -u | wc -l | tr -d ' ')
  if [[ "${owner_count:-0}" -ge 2 ]]; then
    shared="${shared}$(grep -HniE -e "$OWNER_RE" -- "$f" 2>/dev/null | head -3 | cut -d: -f1,2)"$'\n'
  fi
done <<< "$files"
ks_dirs="$(find "$SRC" -mindepth 1 \( -name node_modules -o -name .git -o -name vendor \) -prune -o -type f \( -iname 'UTC--*' -o -iname '*keystore*.json' \) -print 2>/dev/null | sed 's|/[^/]*$||' | sort | uniq -c | awk '$1 >= 2 {print $2}' | head -5)"
for d in $ks_dirs; do shared="${shared}${d}:1"$'\n'; done
shared="$(printf '%s' "$shared" | grep -v '^$' | sort -u || true)"
if [[ "$total" -eq 0 && -z "$ks_dirs" ]]; then
  record "SKIP" "P-390 Quorum key co-location" "No owner, signer or admin key configuration found"
elif [[ -n "$shared" ]]; then
  n=$(printf '%s\n' "$shared" | wc -l | tr -d ' ')
  record "WARN" "P-390 Quorum key co-location" "$n file(s) or directories hold two or more owner, signer or admin keys together: one compromised machine can meet the threshold" "$(printf '%s\n' "$shared" | _pq_show)"
else
  record "PASS" "P-390 Quorum key co-location" "$total file(s) reference owner or signer keys; none holds more than one of a quorum"
fi
