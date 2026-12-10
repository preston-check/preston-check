#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-369
name: Wallet and Custody Signing Lock-In
description: Finds custody and wallet code whose signing scheme is hard-wired to a quantum-vulnerable curve with no migration seam: Solidity authorisation through raw ecrecover instead of pluggable EIP-1271 or ERC-4337 validation, secp256k1 and Ed25519 key generation in wallet and custody code, and threshold-ECDSA/EdDSA (MPC) signing stacks. A blockchain address whose public key has ever been published can never be un-published, so the migration seam has to exist before the machine does.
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
frameworks: NIST-FIPS:204, NIST-FIPS:205, NIST-CSF:2.0:PR.DS, CCSS:9.0, ISO-27001:2022:8.24
cwe: 327
tags: pqc
false_positive_rate: medium
performance_class: fast
origin: Bitcoin and Ethereum (secp256k1), Solana and many custody stacks (Ed25519) all fall to Shor's algorithm, and no standardised post-quantum threshold-signature scheme exists yet. Contracts that validate signatures through EIP-1271 or ERC-4337 can swap the scheme without redeploying; contracts that call ecrecover cannot.
PRESTON_META

echo "P-369: Wallet and Custody Signing Lock-In"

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

ECREC_RE='ecrecover|ECDSA\.(try)?[Rr]ecover\('
AGILE_RE='isValidSignature|IERC1271|ERC-?1271|SignatureChecker|validateUserOp|IAccount|ERC-?4337|ERC-?6900|ERC-?7579'
WALLET_RE='secp256k1|Keypair\.(generate|fromSecretKey|fromSeed)|ed25519_dalek|ed25519-dalek|Ed25519Keypair|ethers\.Wallet|new[[:space:]]+Wallet\(|web3\.eth\.accounts|bitcoinjs|ECPair|eth_account|Account\.from_key|bitcoin::secp256k1|solana_sdk::signer|HDKey|bip32|bip39'
MPC_RE='tss-lib|tss_lib|multi-party-sig|multi-party-ecdsa|CGGMP|GG18|GG20|cb-mpc|zengo|DKLs|[Tt]hreshold[-_ ]?[Ee]cdsa|frost-(core|ed25519|secp256k1|p256|ristretto255)|Frost(Core|Signer)'
PQW_RE='ML[-_ ]?DSA|MLDSA|Dilithium|SLH[-_ ]?DSA|SPHINCS|XMSS|lamport|winternitz|WOTS|QRL|OQS_SIG|post[-_ ]?quantum|quantum[-_ ]?(safe|resistant)'

emitted=0

ec="$(_pq_scan "$ECREC_RE" --include='*.sol' --include='*.vy')"
if [[ -n "$ec" ]]; then
  emitted=1
  n=$(printf '%s\n' "$ec" | wc -l | tr -d ' ')
  agile="$(_pq_files "$AGILE_RE" --include='*.sol' --include='*.vy' | head -1)"
  if [[ -n "$agile" ]]; then
    record "PASS" "P-369 Contract signature validation" "$n ecrecover site(s); pluggable validation (EIP-1271 / ERC-4337) is also present (${agile#"$SRC"/})"
  else
    record "WARN" "P-369 Contract signature validation" "$n ecrecover site(s) and no EIP-1271 or ERC-4337 validation: authorisation is welded to secp256k1 and cannot move to a post-quantum scheme without redeploying" "$(printf '%s\n' "$ec" | _pq_show)"
  fi
fi

wal="$(_pq_scan "$WALLET_RE" "${_PQ_CODE[@]}")"
if [[ -n "$wal" ]]; then
  emitted=1
  n=$(printf '%s\n' "$wal" | wc -l | tr -d ' ')
  pq="$(_pq_files -i "$PQW_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" "${_PQ_DEPS[@]}" | head -1)"
  if [[ -n "$pq" ]]; then
    record "PASS" "P-369 Wallet key types" "$n secp256k1/Ed25519 wallet reference(s); a post-quantum signing path is also present (${pq#"$SRC"/})"
  else
    record "WARN" "P-369 Wallet key types" "$n secp256k1/Ed25519 wallet reference(s) with no post-quantum path: keep key generation and signing behind an interface so the scheme can change" "$(printf '%s\n' "$wal" | _pq_show)"
  fi
fi

mpc="$(_pq_scan "$MPC_RE" "${_PQ_CODE[@]}" "${_PQ_DEPS[@]}" "${_PQ_CONF[@]}")"
if [[ -n "$mpc" ]]; then
  emitted=1
  n=$(printf '%s\n' "$mpc" | wc -l | tr -d ' ')
  record "WARN" "P-369 Threshold signing stack" "$n threshold ECDSA/EdDSA/Schnorr reference(s): quantum-vulnerable and no standardised post-quantum threshold scheme exists yet; track NIST's threshold call and keep the signer replaceable" "$(printf '%s\n' "$mpc" | _pq_show)"
fi

if [[ "$emitted" -eq 0 ]]; then
  record "SKIP" "P-369 Wallet and custody signing" "No wallet, custody signing or contract signature validation found"
fi
