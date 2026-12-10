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
