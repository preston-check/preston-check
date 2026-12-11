#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-367
name: Asymmetric Key Wrapping of Stored Data
description: Finds data and data-encryption keys protected by a classical public key and then stored, exported or archived: RSA-OAEP and PKCS#1 encryption, ECIES, ECDH-ES, NaCl sealed boxes, PGP and age recipients, and cloud KMS RSA wrapping. This is the harvest-now-decrypt-later exposure in its purest form: the ciphertext sits in a backup for years, and anyone who copies it today can open it the day a quantum computer exists.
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
frameworks: NIST-FIPS:203, NIST-CSF:2.0:PR.DS, PCI-DSS:4.0:3.6, ISO-27001:2022:8.24, CNSA:2.0
cwe: 327
tags: pqc
false_positive_rate: medium
performance_class: fast
origin: Financial records are retained for seven to ten years, and an encrypted backup is trivially copied. Wrapping a data key under RSA or an elliptic-curve key means the retention period, not today's attacker, sets the exposure window. NIST SP 800-227 and FIPS 203 describe KEM-based replacements.
PRESTON_META

echo "P-367: Asymmetric Key Wrapping of Stored Data"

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

WRAP_RE='crypto\.(publicEncrypt|privateDecrypt)\(|RSA_PKCS1_(OAEP_)?PADDING|Cipher\.getInstance\([[:space:]]*"RSA(/[A-Z]+/(OAEP|PKCS1)[A-Za-z0-9-]*)?"|padding\.OAEP\(|PKCS1_OAEP|rsa\.encrypt\(|rsa\.(EncryptOAEP|EncryptPKCS1v15)|[Ee]cies|crypto_box_seal|SealedBox|box\.SealAnonymous|["'"'"'](RSA-OAEP(-256)?|RSA1_5|ECDH-ES(\+A(128|192|256)KW)?)["'"'"']|RSAES_OAEP_SHA_(1|256)|RSA_DECRYPT_OAEP_[0-9]+_SHA(1|256)|age1([a-oq-z0-9]|p[a-pr-z0-9]|pq[a-z02-9])[a-z0-9]{50,}|gpg2?[[:space:]]+.*--encrypt|sops[[:space:]].*--(pgp|age)'
KEMW_RE='age1pq1[a-z0-9]{20,}|AGE-SECRET-KEY-PQ-1|age-keygen[[:space:]]+-pq|ML[-_ ]?KEM|MLKEM|FrodoKEM|Classic[-_ ]?McEliece|X-?Wing|OQS_KEM|liboqs|@noble/post-quantum|crystals[-_ ]?kyber|pqc[-_]?kyber|X25519Kyber|Kyber(512|768|1024)'

wrap="$(_pq_scan "$WRAP_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}")"
if [[ -z "$wrap" ]]; then
  record "SKIP" "P-367 Asymmetric key wrapping" "No asymmetric encryption or key wrapping of stored data found"
else
  n=$(printf '%s\n' "$wrap" | wc -l | tr -d ' ')
  kem="$(_pq_files -i "$KEMW_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" "${_PQ_DEPS[@]}" | head -1)"
  if [[ -n "$kem" ]]; then
    record "PASS" "P-367 Asymmetric key wrapping" "$n classical wrapping site(s); a post-quantum KEM is also present (${kem#"$SRC"/})"
  else
    record "WARN" "P-367 Asymmetric key wrapping" "$n site(s) protect data or keys with a classical public key and no ML-KEM hybrid: anything retained for years is exposed to harvest-now-decrypt-later" "$(printf '%s\n' "$wrap" | _pq_show)"
  fi
fi

# A post-quantum age recipient begins age1pq1 (age 1.3.0 and later) and a classical one cannot: the bech32
# alphabet has no digit 1. A file addressed to both is only as strong as the classical recipient, because a
# quantum adversary uses that door, and the age specification says the kinds SHOULD NOT share a file.
AGE_PQ_RECIP='age1pq1[a-z0-9]{20,}'
AGE_CLASSIC_RECIP='age1([a-oq-z0-9]|p[a-pr-z0-9]|pq[a-z02-9])[a-z0-9]{50,}'
mixed="$(_pq_scan "$AGE_PQ_RECIP" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | grep -E "$AGE_CLASSIC_RECIP" || true)"
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  grep -qE "$AGE_CLASSIC_RECIP" "$f" 2>/dev/null && mixed="${mixed}"$'\n'"${f}:1"
done <<< "$(_pq_files "$AGE_PQ_RECIP" --include='*recipient*')"
mixed="$(printf '%s\n' "$mixed" | grep -v '^$' || true)"
if [[ -n "$mixed" ]]; then
  n=$(printf '%s\n' "$mixed" | wc -l | tr -d ' ')
  record "WARN" "P-367 Mixed recipient kinds" "$n place(s) address one file to both a post-quantum and a classical age recipient: it is only as strong as the classical one. Plan a flag day per artifact class and re-encrypt what is stored" "$(printf '%s\n' "$mixed" | _pq_show)"
fi

# A pinned tool older than age 1.3.0 cannot create a post-quantum recipient, so every backup it writes is
# harvestable whatever recipient policy is written down.
V_OLD='v?(0\.[0-9]+|1\.[0-2])([^0-9]|$)'
PIN_RE="(^|[^A-Za-z0-9])AGE[_-]?(VERSION|TAG|RELEASE)[[:space:]]*[=:][[:space:]]*[\"']?${V_OLD}|filippo\.io/age[^[:space:]@]*[[:space:]@]+${V_OLD}|FiloSottile/age/releases/download/${V_OLD}|(^|[^A-Za-z0-9])age-${V_OLD}"
pins="$(_pq_scan "$PIN_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" "${_PQ_DEPS[@]}")"
if [[ -n "$pins" ]]; then
  n=$(printf '%s\n' "$pins" | wc -l | tr -d ' ')
  record "WARN" "P-367 Pinned tool without post-quantum recipients" "$n pin(s) of age older than 1.3.0, the first release with post-quantum recipients: backups written by it cannot be sealed to a post-quantum key" "$(printf '%s\n' "$pins" | _pq_show)"
fi
