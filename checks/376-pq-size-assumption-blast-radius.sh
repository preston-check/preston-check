#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-376
name: PQ Size-Assumption Blast Radius
description: Finds the places where today's small cryptographic artefact sizes are baked in: database columns for signatures, public keys, certificates and tokens limited to 512 characters or fewer, and constants and buffers sized for 64-byte signatures and 32 or 33-byte keys. Post-quantum artefacts are an order of magnitude larger (an ML-DSA-65 signature is 3,309 bytes, its public key 1,952, an ML-KEM-768 ciphertext 1,088), so these are the places a migration breaks first.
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
frameworks: NIST-FIPS:203, NIST-FIPS:204, NIST-CSF:2.0:PR.DS, NIST-IR:8547
cwe: 1284
tags: pqc
false_positive_rate: high
performance_class: fast
origin: Sizes from FIPS 203 and 204: ML-DSA-44 signature 2,420 bytes, public key 1,312; ML-DSA-65 3,309 and 1,952; ML-DSA-87 4,627 and 2,592; ML-KEM-768 public key 1,184, ciphertext 1,088; the smallest SLH-DSA signatures are 7,856 bytes. Migrations stall on column widths, cookie and header limits and fixed message fields more often than on the cryptography.
PRESTON_META

echo "P-376: PQ Size-Assumption Blast Radius"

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

FIELD_RE='(signature|public_?key|pubkey|certificate|cert|jwt|ciphertext|encapsulat[a-z]*)[a-z_]*[[:space:]]+(var)?(char|binary)\([[:space:]]*[0-9]{1,5}[[:space:]]*\)|(signature|public_?key|certificate|jwt|ciphertext)[a-z_]*[[:space:]]*=[[:space:]]*models\.(Char|Binary)Field\([^)]*max_length[[:space:]]*=[[:space:]]*[0-9]{1,5}([^0-9]|$)|(signature|publickey|certificate|jwt|ciphertext)[a-z]*[[:space:]]+String.*@db\.VarChar\([0-9]{1,5}\)|length[[:space:]]*=[[:space:]]*[0-9]{1,5}\)[^;]*(signature|publicKey|certificate|jwt|ciphertext)'
# A column is flagged when it cannot hold the smallest post-quantum artefact of its kind. Raw sizes in bytes: signature
# ML-DSA-44 2420; public key and ciphertext ML-KEM-512 800 and 768; certificate ML-DSA-44 3932 (minimal). A text column
# holds the same bytes as unpadded base64, 4/3 as many characters; a token is a 216-byte header and payload plus that
# signature. Sizes: FIPS 203, 204 and the Post-Quantum Cookbook chapter 2, "Sizes, exactly". One finding per column,
# printed as file:line and never the line itself.
AWK_COLS='
function chk(kind, bin, n,   raw, lim) {
  raw["sig"] = 2420; raw["key"] = 800; raw["cert"] = 3932; raw["ct"] = 768
  if (kind == "jwt") lim = 216 + int((8 * raw["sig"] + 5) / 6)
  else lim = bin ? raw[kind] : int((8 * raw[kind] + 5) / 6)
  return (n < lim)
}
function kind_of(name) {
  if (name ~ /signature/) return "sig"
  if (name ~ /public_?key|pubkey/) return "key"
  if (name ~ /certificate|cert/) return "cert"
  if (name ~ /jwt/) return "jwt"
  if (name ~ /ciphertext|encapsulat/) return "ct"
  return ""
}
{
  t = $0; sub(/^[^:]*:[^:]*:/, "", t); t = tolower(t); hit = 0; u = t
  while (match(u, /(signature|public_?key|pubkey|certificate|cert|jwt|ciphertext|encapsulat[a-z]*)[a-z_]*[ \t]+(var)?(char|binary)\([ \t]*[0-9]+/)) {
    m = substr(u, RSTART, RLENGTH); u = substr(u, RSTART + RLENGTH)
    n = m; sub(/^.*\([ \t]*/, "", n)
    k = kind_of(m); if (k != "" && chk(k, m ~ /binary/, n + 0)) hit = 1
  }
  if (match(t, /(signature|public_?key|certificate|jwt|ciphertext)[a-z_]*[ \t]*=[ \t]*models\.(char|binary)field\([^)]*max_length[ \t]*=[ \t]*[0-9]+/)) {
    m = substr(t, RSTART, RLENGTH); n = m; sub(/^.*=[ \t]*/, "", n)
    k = kind_of(m); if (k != "" && chk(k, m ~ /binaryfield/, n + 0)) hit = 1
  }
  if (match(t, /(signature|publickey|certificate|jwt|ciphertext)[a-z]*[ \t]+string.*@db\.varchar\([ \t]*[0-9]+/)) {
    m = substr(t, RSTART, RLENGTH); n = m; sub(/^.*\([ \t]*/, "", n)
    k = kind_of(m); if (k != "" && chk(k, 0, n + 0)) hit = 1
  }
  if (match(t, /length[ \t]*=[ \t]*[0-9]+\)[^;]*(signature|publickey|certificate|jwt|ciphertext)/)) {
    m = substr(t, RSTART, RLENGTH); n = m; sub(/^[^=]*=[ \t]*/, "", n); sub(/[^0-9].*$/, "", n)
    k = kind_of(m); if (k != "" && chk(k, 0, n + 0)) hit = 1
  }
  if (hit) { split($0, f, ":"); print f[1] ":" f[2] }
}'
CONST_RE='(signature|sig|public_?key|pubkey|pk|cert(ificate)?|ciphertext)_(length|len|size|bytes)[[:space:]]*[:=][[:space:]]*(32|33|48|64|65|66|70|71|72|96|128)([^0-9]|$)|Buffer\.alloc\((64|65)\)[^;]*sig|new[[:space:]]+byte\[(64|65)\][^;]*sig|(sig|signature|pubkey|public_?key)[A-Za-z_]*:[[:space:]]*\[u8;[[:space:]]*(32|33|64|65)\]|(sig|signature|pubkey|publicKey)[A-Za-z]*[[:space:]]+\[(32|33|64|65)\]byte|bytes(32|33|64|65)[[:space:]]+(public[[:space:]]+)?(signature|sig|pubkey|publicKey)'

emitted=0

fields="$(_pq_scan -i "$FIELD_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" --include='*.prisma' | LC_ALL=C awk "$AWK_COLS" | sort -u)"
if [[ -n "$fields" ]]; then
  emitted=1
  n=$(printf '%s\n' "$fields" | wc -l | tr -d ' ')
  record "WARN" "P-376 Storage column sizes" "$n signature, key, certificate or token column(s) too small for the smallest post-quantum artefact of their kind (ML-DSA-44 signature 2,420 bytes, ML-KEM-512 key 800; a base64 text column needs 4/3 of that): an ML-DSA-65 signature is 3,309 bytes and its public key 1,952" "$(printf '%s\n' "$fields" | _pq_show)"
fi

consts="$(_pq_scan -i "$CONST_RE" "${_PQ_CODE[@]}")"
if [[ -n "$consts" ]]; then
  emitted=1
  n=$(printf '%s\n' "$consts" | wc -l | tr -d ' ')
  record "WARN" "P-376 Fixed artefact sizes" "$n constant(s) or buffer(s) sized for a classical signature or key (32 to 128 bytes): post-quantum artefacts are 1,000 to 8,000 bytes" "$(printf '%s\n' "$consts" | _pq_show)"
fi

if [[ "$emitted" -eq 0 ]]; then
  record "SKIP" "P-376 PQ size assumptions" "No small fixed sizes for signatures, keys or certificates found"
fi
