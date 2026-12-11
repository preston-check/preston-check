#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-362
name: TLS Hybrid-KEM Compatibility
description: Finds TLS configuration that blocks post-quantum protection the platform would otherwise provide. Hybrid ML-KEM key exchange exists only in TLS 1.3, and modern OpenSSL, Go, Java and the major browsers negotiate it by default, so a TLS 1.2 ceiling or a key-exchange group list pinned to classical curves actively opts the service out. Also flags static RSA key exchange, which has no forward secrecy at all.
category: infra-scan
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
false_positive_rate: low
performance_class: fast
origin: OpenSSL 3.5 and Go 1.24 negotiate X25519MLKEM768 by default and the major browsers and CDNs already offer it. An explicit classical group list or a TLS 1.2 maximum is therefore a deliberate opt-out of post-quantum key exchange, and static RSA key exchange lets a recorded session be decrypted by anyone who later obtains the key.
PRESTON_META

echo "P-362: TLS Hybrid-KEM Compatibility"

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

SURFACE_RE='ssl_protocols|ssl_ciphers|ssl_ecdh_curve|SSLProtocol|SSLCipherSuite|tls\.Config|tls\.Listen|ListenAndServeTLS|https\.createServer|tls\.createServer|SSLContext|ssl_context|ssl-default-bind|ssl-min-ver|ssl-max-ver|jdk\.tls|tls_minimum_protocol_version|tls_maximum_protocol_version|TLS_RSA_WITH_|ecdh_curves|CurvePreferences|tlsmlkem|tlssecpmlkem|rustls|kx_groups|set1_groups_list'
PQ_GROUP_RE='MLKEM|mlkem|Kyber|kyber'

surface="$(_pq_files "$SURFACE_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | head -1)"
if [[ -z "$surface" ]]; then
  record "SKIP" "P-362 TLS hybrid-KEM compatibility" "No TLS configuration found in this codebase"
  return 0 2>/dev/null || true
fi

# A. A TLS 1.2 ceiling. Hybrid ML-KEM groups exist only in TLS 1.3.
cap_conf="$(_pq_scan 'ssl_protocols|SSLProtocol' "${_PQ_CONF[@]}" | grep -v 'TLSv1\.3' | grep -viE 'SSLProtocol[[:space:]]+(-all[[:space:]]+)?(all|any)([[:space:]]|$)' || true)"
cap_code="$(_pq_scan 'MaxVersion:[[:space:]]*tls\.VersionTLS1[012]|[mM]axVersion:[[:space:]]*.TLSv1(\.[12])?.|secureProtocol:[[:space:]]*.TLSv1_2_method.|ssl\.PROTOCOL_TLSv1_2|maximum_version[[:space:]]*=[[:space:]]*ssl\.TLSVersion\.TLSv1_2|ssl-max-ver[[:space:]]+TLSv1\.[012]|tls_maximum_protocol_version:[[:space:]]*TLSv1_[012]|ssl_conf_command[[:space:]]+Protocol[[:space:]]+-TLSv1\.3|SSLContext\.getInstance\([[:space:]]*"TLSv1\.2"' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}")"
cap="$(printf '%s\n%s\n' "$cap_conf" "$cap_code" | grep -v '^$' || true)"
if [[ -n "$cap" ]]; then
  n=$(printf '%s\n' "$cap" | wc -l | tr -d ' ')
  record "WARN" "P-362 TLS 1.2 ceiling" "$n place(s) cap TLS at 1.2 or omit 1.3; hybrid ML-KEM key exchange needs TLS 1.3" "$(printf '%s\n' "$cap" | _pq_show)"
else
  record "PASS" "P-362 TLS 1.2 ceiling" "No TLS 1.2 ceiling found"
fi

# B. Key-exchange groups pinned to a classical list.
pin_lines="$(_pq_scan 'ssl_ecdh_curve|ssl_conf_command[[:space:]]+(Groups|Curves)|SSLOpenSSLConfCmd[[:space:]]+(Curves|Groups)|ssl-default-bind-curves|ecdh_curves:|ecdhCurve:|jdk\.tls\.namedGroups|set_ecdh_curve\(|SSL_(CTX_)?set1_groups_list\(|[[:space:]]curves[[:space:]]+[A-Za-z0-9:_-]+' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | grep -vE "$PQ_GROUP_RE" || true)"
go_pin=""
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  grep -qE "$PQ_GROUP_RE" "$f" 2>/dev/null || go_pin="${go_pin}${f#"$SRC"/}: CurvePreferences lists only classical curves"$'\n'
done <<< "$(_pq_files 'CurvePreferences' --include='*.go')"
pin="$(printf '%s\n%s\n' "$pin_lines" "$go_pin" | grep -v '^$' || true)"
if [[ -n "$pin" ]]; then
  n=$(printf '%s\n' "$pin" | wc -l | tr -d ' ')
  record "WARN" "P-362 Classical-only key-exchange groups" "$n explicit group list(s) exclude ML-KEM hybrids; the platform default would have negotiated one" "$(printf '%s\n' "$pin" | _pq_show)"
else
  hybrid="$(_pq_files -i "$PQ_GROUP_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | head -1)"
  if [[ -n "$hybrid" ]]; then
    record "PASS" "P-362 Classical-only key-exchange groups" "A hybrid ML-KEM group is configured (${hybrid#"$SRC"/})"
  else
    record "PASS" "P-362 Classical-only key-exchange groups" "No classical-only group pin found; platform defaults apply"
  fi
fi

# B2. Runtime switches that turn the hybrid off without an error. Go negotiates X25519MLKEM768 by default from 1.24
# (and the P-256 and P-384 hybrids from 1.26); GODEBUG=tlsmlkem=0 or tlssecpmlkem=0, a //go:debug directive or a
# godebug line in go.mod reverts the default configuration to a classical group. A comment line does not count,
# but the //go:debug directive has no space after the slashes.
switch="$(_pq_scan 'tlsmlkem[[:space:]]*=[[:space:]]*0|tlssecpmlkem[[:space:]]*=[[:space:]]*0' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" "${_PQ_DEPS[@]}" | grep -vE ':[0-9]+:[[:space:]]*#' | grep -vE ':[0-9]+:[[:space:]]*//[[:space:]]' || true)"
if [[ -n "$switch" ]]; then
  n=$(printf '%s\n' "$switch" | wc -l | tr -d ' ')
  record "WARN" "P-362 Runtime switches that disable the hybrid" "$n setting(s) turn off Go's default hybrid ML-KEM key exchange (tlsmlkem=0 or tlssecpmlkem=0); the default configuration then negotiates a classical group and nothing logs it" "$(printf '%s\n' "$switch" | _pq_show)"
else
  record "PASS" "P-362 Runtime switches that disable the hybrid" "No runtime switch disables the hybrid key exchange"
fi

# B3. rustls: the ring provider has no post-quantum group, and a custom kx_groups list that omits the hybrid
# offers none. The aws-lc-rs provider puts X25519MLKEM768 first by default; the old prefer-post-quantum feature is
# obsolete and has no effect.
rs_ring="$(_pq_scan 'rustls[^#]*["'"'"']ring["'"'"']|crypto::ring|crypto::\{(ring|[^}]*[ ,]ring)[,} ]' --include='*.rs' --include='Cargo.toml' | grep -vE ':[0-9]+:[[:space:]]*(#|//)' | grep -viE 'aws[-_]lc' || true)"
rs_kx=""
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  grep -qiE 'MLKEM|Kyber' "$f" 2>/dev/null && continue
  ln="$(grep -nE 'kx_groups[[:space:]]*[:=]' "$f" 2>/dev/null | head -1 | cut -d: -f1)"
  [[ -n "$ln" ]] && rs_kx="${rs_kx}${f}:${ln}"$'\n'
done <<< "$(_pq_files 'kx_groups[[:space:]]*[:=]' --include='*.rs')"
rs="$(printf '%s\n%s\n' "$rs_ring" "$rs_kx" | grep -v '^$' || true)"
if [[ -n "$rs" ]]; then
  n=$(printf '%s\n' "$rs" | wc -l | tr -d ' ')
  record "WARN" "P-362 Provider without a post-quantum group" "$n rustls setting(s) select the ring provider or a key-exchange group list with no ML-KEM hybrid: the hybrid is not offered and nothing logs it" "$(printf '%s\n' "$rs" | _pq_show)"
fi

# C. Static RSA key exchange: recorded sessions decrypt once the key is ever obtained.
rsa_kx="$(_pq_scan 'TLS_RSA_WITH_[A-Z0-9_]+|(^|[:,"'"'"'= ])(AES(128|256)-(GCM-)?SHA(256|384)?|DES-CBC3-SHA|RC4-SHA)([:,"'"'"' ;]|$)|kRSA' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}")"
if [[ -n "$rsa_kx" ]]; then
  n=$(printf '%s\n' "$rsa_kx" | wc -l | tr -d ' ')
  record "FAIL" "P-362 Static RSA key exchange" "$n cipher suite reference(s) use RSA key transport: no forward secrecy, so recorded traffic is decryptable if the key is ever obtained" "$(printf '%s\n' "$rsa_kx" | _pq_show)"
else
  record "PASS" "P-362 Static RSA key exchange" "No static RSA key-exchange suites referenced"
fi
