#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-388
name: Weak Entropy or Nonces in Key and Signature Generation
description: Finds key, seed and signature-nonce code that falls back to or mixes a non-cryptographic random source, and seeds or nonces taken straight from the clock. Coldcard's firmware (2026-07, about $130M from about 7,300 addresses, reported) silently fell back to a PRNG seeded by device UID and a timer, giving 40-72 bits of entropy that attackers enumerated; Upbit (2025-11) found its signing produced predictable data. Weak entropy leaves no trace until the funds move.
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
frameworks: CCSS:9.0, CWE-338, NIST-CSF:2.0:PR.DS, ISO-27001:2022:8.24, PCI-DSS:4.0:3.6
cwe: 338
tags: incident-2026,custody-signing
false_positive_rate: medium
performance_class: fast
origin: Coldcard, 2026-07-30, about $130M from about 7,300 addresses: since 2021 the firmware could fall back to a MicroPython PRNG seeded by device UID and timer, about 40-72 bits (Halborn, secondary summary; reported). Upbit, 2025-11-27, about $30-36M: Upbit later found its signing produced weak, predictable data (reported; cause not proven).
PRESTON_META

echo "P-388: Weak Entropy or Nonces in Key and Signature Generation"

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

CSPRNG_RE='os\.urandom|secrets\.(token|randbits|choice)|crypto\.randomBytes|getRandomValues|SecureRandom|OsRng|rand\.Read|/dev/urandom|RNGCryptoServiceProvider|getrandom|crypto/rand'
WEAK_RE='random\.(random|randint|seed|choice|getrandbits)|Math\.random|(^|[^A-Za-z0-9_])srand[[:space:]]*\(|java\.util\.Random|new Random\(|mt_rand|math/rand|rand\.Intn'
KEYCTX_RE='private[_-]?key|secret[_-]?key|mnemonic|seed|keypair|generate[_-]?key|entropy|wallet'
CLOCK_RE='(seed|nonce|entropy)[A-Za-z_]*[[:space:]]*[:=][[:space:]]*[^;]*(time\.time|Date\.now|currentTimeMillis|timestamp|getTime\(\)|time\(NULL\)|Instant\.now|DateTime\.(Utc)?Now)|srand[[:space:]]*\([[:space:]]*time|random\.seed\([[:space:]]*(time|int\(time)|new Random\([[:space:]]*(System\.currentTimeMillis|seed)'

files="$(_pq_files -i "$KEYCTX_RE" "${_PQ_CODE[@]}")"
mix=""; clock=""; total=0
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  total=$((total + 1))
  if grep -qE "$CSPRNG_RE" "$f" 2>/dev/null && grep -qE "$WEAK_RE" "$f" 2>/dev/null; then
    mix="${mix}$(grep -HnE "$WEAK_RE" "$f" 2>/dev/null | head -2)"$'\n'
  fi
  c="$(grep -HniE "$CLOCK_RE" "$f" 2>/dev/null | head -2)"
  [[ -n "$c" ]] && clock="${clock}${c}"$'\n'
done <<< "$files"
mix="$(printf '%s' "$mix" | grep -v '^$' || true)"
clock="$(printf '%s' "$clock" | grep -v '^$' || true)"
if [[ "$total" -eq 0 ]]; then
  record "SKIP" "P-388 Entropy in key generation" "No key, seed or nonce generation code found"
else
  if [[ -n "$clock" ]]; then
    n=$(printf '%s\n' "$clock" | wc -l | tr -d ' ')
    record "FAIL" "P-388 Clock-derived seeds and nonces" "$n seed, nonce or entropy value(s) are taken from the clock: predictable, and enumerable by an attacker" "$(printf '%s\n' "$clock" | _pq_show)"
  else
    record "PASS" "P-388 Clock-derived seeds and nonces" "No seed or nonce is derived from the clock"
  fi
  if [[ -n "$mix" ]]; then
    n=$(printf '%s\n' "$mix" | wc -l | tr -d ' ')
    record "WARN" "P-388 Weak RNG beside a CSPRNG" "$n use(s) of a non-cryptographic RNG in a file that also generates keys, seeds or nonces with a CSPRNG: a fallback or mix leaves some of the entropy weak" "$(printf '%s\n' "$mix" | _pq_show)"
  else
    record "PASS" "P-388 Weak RNG beside a CSPRNG" "No non-cryptographic RNG shares a file with key, seed or nonce generation"
  fi
fi
