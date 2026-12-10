#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-393
name: Ambiguous Message Construction Before Signing
description: Finds Go, TypeScript, JavaScript, Rust, Python, Java and Kotlin files that build a message by raw concatenation of fields (bytes.Join with an empty separator, Buffer.concat, array concat, an empty-separator bytes join, adjacent string interpolations, runs of append or extend_from_slice calls) and also hash or sign, with no length prefix, delimiter or canonical encoding anywhere in the file. Without one, different field splits produce identical bytes, so a signature obtained for one message can authorise another. Solidity abi.encodePacked is covered by P-717 and is not scanned here.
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
frameworks: OWASP-SC-Top-10:2025:SC03, CWE:347
cwe: 347
tags: incident-2026,defi-bridge
false_positive_rate: high
performance_class: fast
origin: Wanchain Cardano-BNB bridge incident of 2026-07-20 (about $10M), as reported by a third-party catalogue and the project's own post-mortem: the validator rebuilt the MPC-signed message by raw-concatenating 14 variable-length fields, so a signature for about 3,110 NIGHT is reported to have authorised about 203M; this check flags the construction pattern, not that incident.
PRESTON_META

echo "P-393: Ambiguous Message Construction Before Signing"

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

# The file listing below runs through awk; if awk is broken it lists nothing, which must not read as "nothing found".
am_awk_ok=1
[[ "$(printf 'a\n' | LC_ALL=C awk '{ print }' 2>/dev/null)" == "a" ]] || am_awk_ok=0

# A concatenation that is ambiguous by construction: an empty separator, or a list of parts joined with nothing between.
STRONG_RE='bytes[.]Join[(].*,[[:space:]]*(nil|[[][]]byte[{][}]|[[][]]byte[(]""[)])[)]|Buffer[.]concat[(][[]|[]][.]concat[(][)]|b(""|'"''"')[.]join[(]|(Bytes|ArrayUtils)[.](concat|addAll)[(]|[$][{][^}]+[}][$][{][^}]+[}][$][{]|[{][^}]+[}][{][^}]+[}][{]'
# A single append or copy is normal; a run of them in one file that also hashes is how a message gets assembled.
WEAK_RE='append[(][^)]*[.][.][.][)]|extend_from_slice[(]|System[.]arraycopy[(]|[+]=[[:space:]]*[A-Za-z_]+[.](encode|to_bytes)[(]|[.]set[(][^,)]+,[[:space:]]*(off|pos|cursor|len)'
# The file hashes or signs what it builds.
SINK_RE='[Kk]eccak|[Ss]ha256|Sum256|[Ss]ha3|SHA3|[Ss]ha512|[Bb]lake2|createHash|hashlib|MessageDigest|[.]digest[(]|[.]sign[(]|[Ss]ign[(]|signMessage|secp256k1|ecdsa|[Ee]d25519|ecrecover|[Hh]mac|HMAC'
# Evidence that the file frames its fields: a length prefix, a delimiter, or a canonical or schema-based encoding.
# Only code lines count; a comment that mentions a delimiter proves nothing about what the code does.
FRAME_RE='length.?prefix|len.?prefix|lenprefix|varint|uvarint|prefixed|delimit|separator|canonical|(^|[^a-z])rlp([^a-z]|$)|protobuf|proto[.]marshal|borsh|bincode|cbor|abi[.]encode|abicoder|struct[.]pack|encodelength|putuint(16|32|64)[(][^)]*len[(]|writeuint(16|32)(be|le)[(][^)]*[.]length'
MSG_LANGS=(--include='*.go' --include='*.ts' --include='*.tsx' --include='*.js' --include='*.jsx' --include='*.mjs' --include='*.cjs' --include='*.rs' --include='*.py' --include='*.java' --include='*.kt')

am_hits=""
am_framed=0
am_files="$(_pq_files "$STRONG_RE|$WEAK_RE" "${MSG_LANGS[@]}" | grep -vE '[.]pb[.]go$|_generated[.]|[.]d[.]ts$' || true)"
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  grep -qE "$SINK_RE" "$f" 2>/dev/null || continue
  strong=$(grep -cE "$STRONG_RE" "$f" 2>/dev/null || true)
  weak=$(grep -cE "$WEAK_RE" "$f" 2>/dev/null || true)
  if [[ "${strong:-0}" -lt 1 && "${weak:-0}" -lt 3 ]]; then continue; fi
  if grep -qiE "$FRAME_RE" < <(grep -vE '^[[:space:]]*(//|#|/[*]|[*])' "$f" 2>/dev/null); then
    am_framed=$((am_framed + 1))
  else
    am_hits="${am_hits}$(grep -HnIE -e "$STRONG_RE|$WEAK_RE" "$f" 2>/dev/null)"$'\n'
  fi
done <<< "$am_files"
am_hits="$(printf '%s\n' "$am_hits" | grep -v '^$' || true)"

if [[ -n "$am_hits" ]]; then
  n=$(printf '%s\n' "$am_hits" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
  record "WARN" "P-393 Ambiguous message construction" "$n file(s) concatenate fields and then hash or sign with no length prefix, delimiter or canonical encoding: different field splits can yield the same signed bytes" "$(printf '%s\n' "$am_hits" | _pq_show)"
elif [[ "$am_framed" -gt 0 ]]; then
  record "PASS" "P-393 Ambiguous message construction" "$am_framed file(s) concatenate fields before hashing or signing and show a length prefix, delimiter or canonical encoding"
elif [[ "$am_awk_ok" -eq 1 ]]; then
  record "SKIP" "P-393 Ambiguous message construction" "No field concatenation feeding a hash or signature found"
fi
if [[ "$am_awk_ok" -eq 0 ]]; then
  record "WARN" "P-393 Ambiguous message construction" "A file could not be parsed (awk failed); findings above may be incomplete"
fi
