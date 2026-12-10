#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-375
name: Crypto-Agility: Hard-Coded Algorithms
description: Measures how many places an algorithm is fixed as a string literal at the call site (RS256, SHA256withECDSA, RSA/ECB/OAEP, WebCrypto algorithm names, Go and Python key generators) and whether any configuration, provider or registry indirection exists. Migrating to post-quantum algorithms is mostly a question of how many places must change; a codebase with the algorithm in one configurable place can move in a sprint, and one with it scattered across dozens of files cannot.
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
frameworks: NIST-CSF:2.0:PR.DS, PCI-DSS:4.0:12.3.3, ISO-27001:2022:8.24, NIST-IR:8547
cwe: 327
tags: pqc
false_positive_rate: high
performance_class: fast
origin: Crypto-agility, the ability to change algorithms without rewriting the system, is the central recommendation of NIST IR 8547 and of national migration roadmaps. PCI DSS 4.0 requirement 12.3.3 already expects an inventory of cryptographic suites and a plan for changes. Counting hard-coded call sites is a proxy, which is why the false-positive rate is recorded as high.
PRESTON_META

echo "P-375: Crypto-Agility: Hard-Coded Algorithms"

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

HARD_RE='["'"'"'](RS|PS|ES)(256|384|512)["'"'"']|["'"'"']EdDSA["'"'"']|Signature\.getInstance\(["'"'"']|KeyPairGenerator\.getInstance\(["'"'"'](RSA|EC)|Cipher\.getInstance\(["'"'"']RSA|generateKeyPair(Sync)?\(.(rsa|ec|ed25519)|createSign\(.|name:[[:space:]]*.(RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|ECDH|Ed25519|X25519).|rsa\.(GenerateKey|SignPKCS1v15|EncryptOAEP)|ecdsa\.GenerateKey|ed25519\.GenerateKey|rsa\.generate_private_key|ec\.generate_private_key|Ed25519PrivateKey\.generate|ECDsa\.Create|RSA\.Create'
AGILITY_RE='process\.env\.[A-Z_]*(ALG|ALGORITHM|CIPHER|SIGNING)[A-Z_]*|os\.(environ|getenv)[^)]*(ALG|ALGORITHM|CIPHER|SIGNING)|getenv\([^)]*(ALG|ALGORITHM)|algorithms?[[:space:]]*:[[:space:]]*(config|cfg|settings|options|env)|CryptoProvider|SignatureScheme|AlgorithmRegistry|CipherSuite(Registry|Provider)|crypto[-_ ]?agil|JWT_ALG|SIGNING_ALG|key_?version'
SITE_THRESHOLD=5
FILE_THRESHOLD=3

sites="$(_pq_scan "$HARD_RE" "${_PQ_CODE[@]}")"
if [[ -z "$sites" ]]; then
  record "SKIP" "P-375 Crypto-agility" "No hard-coded cryptographic algorithm identifiers found"
else
  n=$(printf '%s\n' "$sites" | wc -l | tr -d ' ')
  nfiles=$(printf '%s\n' "$sites" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
  agile="$(_pq_files -i "$AGILITY_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | head -1)"
  if [[ "$n" -ge "$SITE_THRESHOLD" && "$nfiles" -ge "$FILE_THRESHOLD" && -z "$agile" ]]; then
    record "WARN" "P-375 Crypto-agility" "$n hard-coded algorithm site(s) across $nfiles file(s) and no configuration, provider or registry indirection: a post-quantum migration touches every one" "$(printf '%s\n' "$sites" | _pq_show)"
  elif [[ -n "$agile" ]]; then
    record "PASS" "P-375 Crypto-agility" "$n hard-coded site(s) across $nfiles file(s), with algorithm indirection present (${agile#"$SRC"/})"
  else
    record "PASS" "P-375 Crypto-agility" "$n hard-coded algorithm site(s) across $nfiles file(s): few enough to migrate by hand"
  fi
fi
