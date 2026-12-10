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
  find "$SRC" "${prune[@]}" -type f \( "${names[@]}" \) -print 2>/dev/null \
    | SKIP="$_PQ_SKIP" PFX="$SRC/" awk '{ r = $0; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1); if (r !~ ENVIRON["SKIP"]) print }' \
    | tr '\n' '\0' \
    | xargs -0 -P "$_PQ_JOBS" -n 40 grep -lIE $ci -e "$pattern" 2>/dev/null \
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
# Findings echo matched source lines, and a matched line can carry a credential (a literal key,
# a -storepass flag, a one-line JWK with its private parameter). Every findings argument goes
# through _pq_show, which keeps file:line and the surrounding code and masks the credential.
_pq_show() {
  head -10 | awk '
    function mask_flags(c,    i) {
      for (i = 1; i <= nflags; i++) gsub(flags[i] "[ =]+[^ ]+", flags[i] " <redacted>", c)
      gsub("pass:[^ ]+", "pass:<redacted>", c)
      return c
    }
    function mask_jwk(c,    out) {
      out = ""
      while (match(c, JWK)) { out = out substr(c, 1, RSTART - 1) "\"<private-parameter>\": \"<redacted>\""; c = substr(c, RSTART + RLENGTH) }
      return out c
    }
    function mask_call_literals(c,    out, m, i) {
      out = ""
      while (match(c, CALL)) { m = substr(c, RSTART, RLENGTH); i = index(m, ","); out = out substr(c, 1, RSTART - 1) substr(m, 1, i) " \"<redacted>\""; c = substr(c, RSTART + RLENGTH) }
      return out c
    }
    function mask_assignments(c,    out) {
      out = ""
      while (match(c, ASSIGN)) { out = out substr(c, 1, RSTART - 1) "<credential redacted>"; c = substr(c, RSTART + RLENGTH) }
      return out c
    }
    function mask_phrases(c,    out, q, t) {
      out = ""
      while (match(c, /"[^"]*"/)) {
        q = substr(c, RSTART, RLENGTH); t = q
        out = out substr(c, 1, RSTART - 1) ((length(q) >= 25 && gsub(/ /, " ", t) >= 3) ? "\"<redacted>\"" : q)
        c = substr(c, RSTART + RLENGTH)
      }
      return out c
    }
    function mask_tokens(c,    out, tok) {
      out = ""
      while (match(c, /[A-Za-z0-9+\/=_]+/)) {
        tok = substr(c, RSTART, RLENGTH)
        out = out substr(c, 1, RSTART - 1) ((length(tok) >= 28 && tok ~ /[0-9]/) ? "<redacted>" : tok)
        c = substr(c, RSTART + RLENGTH)
      }
      return out c
    }
    BEGIN {
      nflags = split("-storepass -keypass -passin -passout -srcstorepass -deststorepass -pass --passphrase --password --storepass", flags, " ")
      ASSIGN = "[A-Za-z_]*(pass|PASS|Pass|secret|SECRET|Secret|token|TOKEN|Token|api_?key|API_?KEY|[Aa]pi[Kk]ey|private_?key|PRIVATE_?KEY|[Pp]rivate[Kk]ey|mnemonic|MNEMONIC|[Mm]nemonic|seed|SEED|[Ss]eed)[A-Za-z_]*[ \t]*[:=][ \t]*(\"[^\"]*\"|\047[^\047]*\047|[^ \t,;)]+)"
      CALL = "(sign|encode)\\([^,()]*,[ \t]*(\"[^\"]*\"|\047[^\047]*\047)"
      JWK = "\"(d|p|q|dp|dq|qi|k)\"[ \t]*:[ \t]*\"[^\"]*\""
    }
    {
      pre = ""; c = $0
      if (match(c, /^[^:]+:([0-9]+:)?/)) { pre = substr(c, 1, RLENGTH); c = substr(c, RLENGTH + 1) }
      c = mask_flags(c); c = mask_jwk(c); c = mask_call_literals(c); c = mask_assignments(c); c = mask_phrases(c); c = mask_tokens(c)
      print pre c
    }
  '
}
# --- pqc-common:end

FIELD_RE='(signature|public_?key|pubkey|certificate|cert|jwt|ciphertext|encapsulat[a-z]*)[a-z_]*[[:space:]]+(var)?(char|binary)\([[:space:]]*([0-9]{1,2}|[1-4][0-9]{2}|50[0-9]|51[0-2])[[:space:]]*\)|(signature|public_?key|certificate|jwt|ciphertext)[a-z_]*[[:space:]]*=[[:space:]]*models\.(Char|Binary)Field\([^)]*max_length[[:space:]]*=[[:space:]]*([0-9]{1,2}|[1-4][0-9]{2}|50[0-9]|51[0-2])([^0-9]|$)|(signature|publickey|certificate|jwt|ciphertext)[a-z]*[[:space:]]+String.*@db\.VarChar\(([0-9]{1,2}|[1-4][0-9]{2}|50[0-9]|51[0-2])\)|length[[:space:]]*=[[:space:]]*([0-9]{1,2}|[1-4][0-9]{2}|50[0-9]|51[0-2])\)[^;]*(signature|publicKey|certificate|jwt|ciphertext)'
CONST_RE='(signature|sig|public_?key|pubkey|pk|cert(ificate)?|ciphertext)_(length|len|size|bytes)[[:space:]]*[:=][[:space:]]*(32|33|48|64|65|66|70|71|72|96|128)([^0-9]|$)|Buffer\.alloc\((64|65)\)[^;]*sig|new[[:space:]]+byte\[(64|65)\][^;]*sig|(sig|signature|pubkey|public_?key)[A-Za-z_]*:[[:space:]]*\[u8;[[:space:]]*(32|33|64|65)\]|(sig|signature|pubkey|publicKey)[A-Za-z]*[[:space:]]+\[(32|33|64|65)\]byte|bytes(32|33|64|65)[[:space:]]+(public[[:space:]]+)?(signature|sig|pubkey|publicKey)'

emitted=0

fields="$(_pq_scan -i "$FIELD_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" --include='*.prisma')"
if [[ -n "$fields" ]]; then
  emitted=1
  n=$(printf '%s\n' "$fields" | wc -l | tr -d ' ')
  record "WARN" "P-376 Storage column sizes" "$n signature, key, certificate or token column(s) of 512 characters or fewer: an ML-DSA-65 signature is 3,309 bytes and its public key 1,952" "$(printf '%s\n' "$fields" | _pq_show)"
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
