#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-373
name: PQ Implementation Hygiene
description: Checks the post-quantum code a team has written or configured itself. Flags hand-written lattice arithmetic (NTT, Barrett and Montgomery reduction, polynomial routines) in application code, which should be a vetted FIPS 203/204 library instead, and derandomised or seed-taking encapsulation outside tests, which FIPS 203 permits only for known-answer testing because it destroys the scheme's security guarantees.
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
frameworks: NIST-FIPS:203, NIST-FIPS:204, NIST-FIPS:205, NIST-CSF:2.0:PR.DS, CNSA:2.0
cwe: 327
tags: pqc
false_positive_rate: low
performance_class: fast
origin: Lattice schemes are easy to get subtly wrong: timing leaks in division and reduction (KyberSlash), unchecked inputs, and deterministic encapsulation each break the security proof without breaking the tests. FIPS 203 limits encapsulation with caller-supplied randomness to testing.
PRESTON_META

echo "P-373: PQ Implementation Hygiene"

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

PQCTX_RE='kyber|dilithium|ml[-_ ]?kem|ml[-_ ]?dsa|mlkem|mldsa|lattice|falcon[-_]?(512|1024)|ntru|sphincs|slh[-_ ]?dsa'
LATTICE_RE='(^|[^A-Za-z0-9])(inv)?ntt[A-Za-z0-9_]*[[:space:]]*\(|barrett_reduce|montgomery_reduce|poly_(mul|add|sub|reduce|ntt|invntt)|polyvec_|(^|[^A-Za-z0-9])NTT([^A-Za-z0-9]|$)'
DERAND_RE='(encaps|encapsulate)[A-Za-z0-9_]*(derand|deterministic|_internal|WithSeed|_seed)|crypto_kem_enc_derand|EncapsulateDerand|encapsDerand'
VETTED_RE='(^|/)(pqclean|liboqs|libcrux|mlkem-native|mldsa-native|circl|bouncycastle|bc-java|noble-post-quantum)(/|$)'

pqfiles="$(_pq_files -i "$PQCTX_RE" "${_PQ_CODE[@]}" | grep -viE "$VETTED_RE" || true)"
if [[ -z "$pqfiles" ]]; then
  record "SKIP" "P-373 PQ implementation hygiene" "No post-quantum code found"
else
  custom=""
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    hit="$(grep -HnE "$LATTICE_RE" "$f" 2>/dev/null | head -3 || true)"
    [[ -n "$hit" ]] && custom="${custom}${hit}"$'\n'
  done <<< "$pqfiles"
  custom="$(printf '%s' "$custom" | grep -v '^$' || true)"
  if [[ -n "$custom" ]]; then
    n=$(printf '%s\n' "$custom" | wc -l | tr -d ' ')
    record "WARN" "P-373 Hand-written lattice arithmetic" "$n hand-written NTT/reduction/polynomial routine(s) in application code: use a vetted FIPS 203/204 implementation (timing flaws such as KyberSlash live exactly here)" "$(printf '%s\n' "$custom" | _pq_show)"
  else
    record "PASS" "P-373 Hand-written lattice arithmetic" "No hand-written lattice arithmetic in application code"
  fi

  derand="$(_pq_scan -i "$DERAND_RE" "${_PQ_CODE[@]}" | grep -viE "$VETTED_RE" || true)"
  if [[ -n "$derand" ]]; then
    n=$(printf '%s\n' "$derand" | wc -l | tr -d ' ')
    record "FAIL" "P-373 Derandomised encapsulation" "$n use(s) of deterministic or seed-taking encapsulation outside tests: FIPS 203 allows this only for known-answer testing, and it destroys the scheme's security" "$(printf '%s\n' "$derand" | _pq_show)"
  else
    record "PASS" "P-373 Derandomised encapsulation" "No derandomised encapsulation outside tests"
  fi

  # A hybrid is only as good as its combiner. Hashing only the two shared secrets round-trips and binds nothing; the
  # published constructions (X-Wing, the HPKE hybrid KEMs) bind the ciphertexts and the public key as well. A file
  # that holds both a classical key-agreement and an ML-KEM or Kyber operation and derives a key with a hash or KDF,
  # and names no published construction, is combining them by hand. A TLS group name (X25519MLKEM768) is the
  # library's own combiner and does not count.
  COMB_CLASSIC='x25519|ecdh|curve25519'
  COMB_PQ='mlkem|ml_kem|ml-kem|kyber'
  COMB_KDF='hkdf|kdf|sha-?(256|384|512)|sha3|blake2|[.]digest|digest[(]'
  COMB_SAFE='x-?wing|x_wing|hpke|x25519mlkem768|x25519kyber768|secp256r1mlkem768|secp384r1mlkem1024'
  comb=""
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    grep -qiE "$COMB_CLASSIC" "$f" 2>/dev/null || continue
    grep -qiE "$COMB_PQ" "$f" 2>/dev/null || continue
    grep -qiE "$COMB_KDF" "$f" 2>/dev/null || continue
    grep -qiE "$COMB_SAFE" "$f" 2>/dev/null && continue
    ln="$(grep -niE "$COMB_PQ" "$f" 2>/dev/null | head -1 | cut -d: -f1)"
    comb="${comb}${f}:${ln:-1}"$'\n'
  done <<< "$pqfiles"
  comb="$(printf '%s' "$comb" | grep -v '^$' || true)"
  if [[ -n "$comb" ]]; then
    n=$(printf '%s\n' "$comb" | wc -l | tr -d ' ')
    record "WARN" "P-373 Hand-written hybrid combiner" "$n file(s) combine a classical key agreement with ML-KEM by hand and name no published hybrid construction: a combiner that hashes only the two shared secrets binds neither ciphertext nor public key. Use X-Wing or an HPKE hybrid KEM" "$(printf '%s\n' "$comb" | _pq_show)"
  else
    record "PASS" "P-373 Hand-written hybrid combiner" "No hand-written hybrid combiner found"
  fi
fi
