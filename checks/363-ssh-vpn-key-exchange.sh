#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-363
name: SSH, VPN and IPsec Key Exchange
description: Checks the remote-access stack for quantum-vulnerable key exchange. Flags SSH KexAlgorithms lists that pin away from the post-quantum hybrids (mlkem768x25519-sha256, sntrup761x25519-sha512), RSA and DSA host and user key types, IPsec proposals with no additional post-quantum key exchange, and WireGuard peers without a preshared key (the preshared key is WireGuard's post-quantum protection). Reports file paths and counts only; these files hold secrets.
category: infra-scan
severity: medium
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
false_positive_rate: low
performance_class: fast
origin: OpenSSH 9.0 added the sntrup761x25519 hybrid and OpenSSH 10.0 made mlkem768x25519-sha256 the default, so only an explicit KexAlgorithms pin can lose it. RFC 9370 adds extra key exchanges to IKEv2. WireGuard has no post-quantum handshake, but a preshared key keeps recorded sessions safe.
PRESTON_META

echo "P-363: SSH, VPN and IPsec Key Exchange"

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
    # A literal or token is evidence only if every word in it is a cryptographic name or a number.
    # Anything else is masked, so unknown content can never be printed (fail-safe by default).
    function benign(s,    t, i, n, ch, prev, nxt, parts, piece) {
      gsub(/^["\047`]|["\047`]$/, "", s)
      if (s == "") return 1
      t = ""; prev = ""
      for (i = 1; i <= length(s); i++) {
        ch = substr(s, i, 1); nxt = substr(s, i + 1, 1)
        if (prev != "" && ((prev ~ /[a-z]/ && ch ~ /[A-Z]/) || (prev ~ /[A-Za-z]/ && ch ~ /[0-9]/) || (prev ~ /[0-9]/ && ch ~ /[A-Za-z]/) || (prev ~ /[A-Z]/ && ch ~ /[A-Z]/ && nxt ~ /[a-z]/))) t = t " "
        t = t ch; prev = ch
      }
      gsub(/[^A-Za-z0-9]+/, " ", t)
      n = split(tolower(t), parts, " ")
      for (i = 1; i <= n; i++) {
        piece = parts[i]
        if (piece == "" || piece ~ /^[0-9]+$/ || length(piece) == 1) continue
        if (!(piece in VOC)) return 0
      }
      return 1
    }
    function mask_flags(c,    i, out, f) {
      for (i = 1; i <= nflags; i++) {
        f = flags[i]; out = ""
        while (match(c, "(^|[ \t])" f "[ \t=]+(\"[^\"]*\"|\047[^\047]*\047|[^ \t]+)")) {
          out = out substr(c, 1, RSTART - 1) (substr(c, RSTART, 1) ~ /[ \t]/ ? substr(c, RSTART, 1) : "") f " <redacted>"
          c = substr(c, RSTART + RLENGTH)
        }
        c = out c
      }
      gsub("pass:[^ \t]+", "pass:<redacted>", c)
      return c
    }
    function mask_jwk(c,    out) {
      out = ""
      while (match(c, JWK)) { out = out substr(c, 1, RSTART - 1) "\"<private-parameter>\": \"<redacted>\""; c = substr(c, RSTART + RLENGTH) }
      return out c
    }
    function mask_assignments(c,    out) {
      out = ""
      while (match(c, ASSIGN)) { out = out substr(c, 1, RSTART - 1) "<credential redacted>"; c = substr(c, RSTART + RLENGTH) }
      return out c
    }
    function mask_literals(c,    out, q) {
      out = ""
      while (match(c, QLIT)) {
        q = substr(c, RSTART, RLENGTH)
        out = out substr(c, 1, RSTART - 1) (benign(q) ? q : "\"<redacted>\"")
        c = substr(c, RSTART + RLENGTH)
      }
      return out c
    }
    function mask_tokens(c,    out, tok) {
      out = ""
      while (match(c, /[A-Za-z0-9+\/=_-]+/)) {
        tok = substr(c, RSTART, RLENGTH)
        out = out substr(c, 1, RSTART - 1) ((length(tok) >= 20 && !benign(tok)) ? "<redacted>" : tok)
        c = substr(c, RSTART + RLENGTH)
      }
      return out c
    }
    BEGIN {
      nflags = split("-storepass -keypass -srckeypass -destkeypass -srcstorepass -deststorepass -passin -passout -pass -pw --passphrase --password --storepass /p", flags, " ")
      split("rsa ecdsa ecdh ecies eddsa dsa dh ec ecb cbc gcm ctr ccm cfb ofb oaep pss pkcs padding nopadding no with and mgf sha md hmac hkdf pbkdf scrypt argon bcrypt aes des triple desede blowfish rc chacha poly curve prime secp sect brainpool nist es rs ps hs wrap kw cmac gmac kdf tls ssl tlsv sslv ssh kyber dilithium falcon sphincs ml kem slh fn xmss lms hss frodo mceliece hqc ed bls bn alt groth plonk kzg jwt jws jwe pem der oid ecdhe dhe edh ecc secg customer master key spec symmetric default sign verify encrypt decrypt usage algorithm alg algo size length bits mode name named", v, " ")
      for (k in v) VOC[v[k]] = 1
      QLIT = "\"[^\"]*\"|\047[^\047]*\047|`[^`]*`"
      ASSIGN = "[A-Za-z_]*(pass|PASS|Pass|secret|SECRET|Secret|token|TOKEN|Token|api_?key|API_?KEY|[Aa]pi[Kk]ey|private_?key|PRIVATE_?KEY|[Pp]rivate[Kk]ey|mnemonic|MNEMONIC|[Mm]nemonic|seed|SEED|[Ss]eed)[A-Za-z_]*[\"\047]?\\]?([ \t]*:[ \t]*[A-Za-z_][A-Za-z0-9_<>., |]*)?[ \t]*[:=][ \t]*(\"[^\"]*\"|\047[^\047]*\047|`[^`]*`|[^ \t,;)]+)"
      JWK = "\"(d|p|q|dp|dq|qi|k)\"[ \t]*:[ \t]*\"[^\"]*\""
    }
    {
      pre = ""; c = $0
      if (match(c, /^[^:]+:([0-9]+:)?/)) { pre = substr(c, 1, RLENGTH); c = substr(c, RLENGTH + 1) }
      c = mask_flags(c); c = mask_jwk(c); c = mask_assignments(c); c = mask_literals(c); c = mask_tokens(c)
      print pre c
    }
  '
}
# --- pqc-common:end

emitted=0

# SSH key exchange. Defaults on current OpenSSH already include a hybrid, so
# only an explicit KexAlgorithms pin can lose it.
kex="$(_pq_scan '(^|[[:space:]])KexAlgorithms[[:space:]=]' "${_PQ_CONF[@]}" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' || true)"
if [[ -n "$kex" ]]; then
  emitted=1
  kex_classical="$(printf '%s\n' "$kex" | grep -viE 'mlkem|sntrup761' || true)"
  if [[ -n "$kex_classical" ]]; then
    n=$(printf '%s\n' "$kex_classical" | wc -l | tr -d ' ')
    record "WARN" "P-363 SSH key exchange" "$n KexAlgorithms pin(s) with no post-quantum hybrid (mlkem768x25519-sha256, sntrup761x25519-sha512)" "$(printf '%s\n' "$kex_classical" | _pq_show)"
  else
    record "PASS" "P-363 SSH key exchange" "KexAlgorithms includes a post-quantum hybrid"
  fi
fi

# RSA and DSA host and user keys.
keytypes="$(_pq_scan '(HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|HostKey)[[:space:]=].*(ssh-rsa|ssh-dss|rsa-sha2|id_rsa|id_dsa)' "${_PQ_CONF[@]}" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' || true)"
if [[ -n "$keytypes" ]]; then
  emitted=1
  n=$(printf '%s\n' "$keytypes" | wc -l | tr -d ' ')
  record "WARN" "P-363 SSH host and user key types" "$n RSA/DSA key type reference(s): quantum-vulnerable and, for ssh-rsa and ssh-dss, already deprecated" "$(printf '%s\n' "$keytypes" | _pq_show)"
fi

# IPsec: classical-only proposals.
ike="$(_pq_scan '^[[:space:]]*(ike|esp|proposals)[[:space:]]*=.*(modp|ecp[0-9]|curve25519|x25519)' --include='*.conf' --include='*.secrets' --include='*.j2' --include='swanctl.conf' | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' || true)"
if [[ -n "$ike" ]]; then
  emitted=1
  ike_classical="$(printf '%s\n' "$ike" | grep -viE 'ke1_|ke1=|mlkem' || true)"
  if [[ -n "$ike_classical" ]]; then
    n=$(printf '%s\n' "$ike_classical" | wc -l | tr -d ' ')
    record "WARN" "P-363 IPsec key exchange" "$n IKE/ESP proposal(s) use only classical key exchange; add a post-quantum additional exchange (RFC 9370, ke1_ with ML-KEM)" "$(printf '%s\n' "$ike_classical" | _pq_show)"
  else
    record "PASS" "P-363 IPsec key exchange" "IKE proposals include an additional post-quantum key exchange"
  fi
fi

# WireGuard: report file paths and counts only; these files contain private keys.
wg_findings=""
wg_peers_total=0
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  grep -qE '^\[Interface\]' "$f" 2>/dev/null || continue
  peers=$(grep -cE '^\[Peer\]' "$f" 2>/dev/null)
  psk=$(grep -ciE '^[[:space:]]*PresharedKey[[:space:]]*=' "$f" 2>/dev/null)
  wg_peers_total=$((wg_peers_total + peers))
  if [[ "$psk" -lt "$peers" ]]; then
    wg_findings="${wg_findings}${f#"$SRC"/}: ${peers} peer(s), ${psk} preshared key(s)"$'\n'
  fi
done <<< "$(_pq_files '^\[Peer\]' --include='*.conf' --include='*.wg' --include='*.j2' --include='*.template')"
if [[ "$wg_peers_total" -gt 0 ]]; then
  emitted=1
  if [[ -n "$wg_findings" ]]; then
    n=$(printf '%s' "$wg_findings" | grep -c '^' | tr -d ' ')
    record "WARN" "P-363 WireGuard preshared keys" "$n WireGuard config(s) have peers without a PresharedKey, which is WireGuard's only post-quantum protection" "$(printf '%s' "$wg_findings" | _pq_show)"
  else
    record "PASS" "P-363 WireGuard preshared keys" "Every WireGuard peer has a PresharedKey"
  fi
fi

if [[ "$emitted" -eq 0 ]]; then
  record "SKIP" "P-363 SSH, VPN and IPsec key exchange" "No SSH, IPsec or WireGuard configuration found"
fi
