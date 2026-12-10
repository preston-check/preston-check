#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-361
name: Post-Quantum Key Exchange Readiness
description: Finds classical-only key agreement (ECDH, finite-field DH, X25519/X448, libsodium boxes) in application code and checks whether any post-quantum or hybrid KEM (ML-KEM, X25519MLKEM768, FrodoKEM, liboqs) is in use alongside it. Key exchange is the urgent half of the quantum problem: recorded traffic is harvested now and decrypted later, and that cannot be fixed retroactively.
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
frameworks: NIST-FIPS:203, NIST-CSF:2.0:PR.DS, PCI-DSS:4.0:4.2.1, ISO-27001:2022:8.24, CNSA:2.0
cwe: 327
tags: pqc
false_positive_rate: medium
performance_class: fast
origin: Shor's algorithm breaks every classical key-agreement scheme. FIPS 203 (ML-KEM) was finalised in August 2024, and hybrid X25519MLKEM768 is now the default in OpenSSL 3.5, OpenSSH 10, Go 1.24 and the major browsers.
PRESTON_META

echo "P-361: Post-Quantum Key Exchange Readiness"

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

KA_RE='createECDH\(|createDiffieHellman(Group)?\(|crypto\.diffieHellman\(|name:[[:space:]]*.ECDH.|name:[[:space:]]*.X25519.|KeyAgreement\.getInstance\([[:space:]]*"(ECDH|DH|X25519|X448|XDH|DiffieHellman)|crypto/ecdh|ecdh\.(X25519|P256|P384|P521)\(|curve25519\.(X25519|ScalarMult)|X25519PrivateKey|X448PrivateKey|ec\.ECDH\(|dh\.generate_parameters|nacl\.public|crypto_box_|crypto_kx_|crypto_scalarmult|x25519_dalek|x25519-dalek|p256::ecdh|k256::ecdh|ring::agreement|ECDiffieHellman|Curve25519\.KeyAgreement|P256\.KeyAgreement|EVP_PKEY_derive|ECDH_compute_key|DH_compute_key|openssl[[:space:]]+dhparam'
KEM_RE='ML[-_ ]?KEM|MLKEM|mlkem768x25519|sntrup761|FrodoKEM|Classic[-_ ]?McEliece|X-?Wing|OQS_KEM|liboqs|oqs-provider|@noble/post-quantum|crystals[-_ ]?kyber|pqc[-_]?kyber|pqcrypto[-_]kyber|X25519Kyber|Kyber(512|768|1024)|crypto/mlkem'

ka="$(_pq_scan "$KA_RE" "${_PQ_CODE[@]}")"
if [[ -z "$ka" ]]; then
  record "SKIP" "P-361 PQ key exchange" "No classical key-agreement code found"
else
  n=$(printf '%s\n' "$ka" | wc -l | tr -d ' ')
  kem="$(_pq_files -i "$KEM_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" "${_PQ_DEPS[@]}" | head -1)"
  if [[ -n "$kem" ]]; then
    record "PASS" "P-361 PQ key exchange" "$n classical key-agreement site(s); a post-quantum or hybrid KEM is present (${kem#"$SRC"/})"
  else
    record "WARN" "P-361 PQ key exchange" "$n classical key-agreement site(s) with no ML-KEM or hybrid KEM anywhere: harvest-now-decrypt-later exposure" "$(printf '%s\n' "$ka" | _pq_show)"
  fi
fi
