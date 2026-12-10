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
fi
