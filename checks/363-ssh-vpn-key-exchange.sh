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

emitted=0

# SSH key exchange. Defaults on current OpenSSH already include a hybrid, so
# only an explicit KexAlgorithms pin can lose it.
kex="$(_pq_scan '(^|[[:space:]])KexAlgorithms[[:space:]=]' "${_PQ_CONF[@]}" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' || true)"
if [[ -n "$kex" ]]; then
  emitted=1
  # One classification per value. A plain list replaces the defaults, so it must name a hybrid, and the client sends
  # it in order: the first algorithm the server also supports wins, so a hybrid listed after a classical group is
  # never chosen. A leading + appends to the default list, whose first entry is already a hybrid. A leading ^
  # prepends, so the first listed algorithm decides, as in a plain list. A leading - removes algorithms from the
  # default list: removing the hybrid, by name or by a pattern that matches it, leaves a classical group to be
  # negotiated. Values may be quoted. Patterns are OpenSSH match patterns (* and ?); every other character is
  # literal, so they are matched by a small iterative glob matcher (backtracking only to the last *, so a hostile pattern with
  # many stars cannot stall the scan) and never turned into a regular expression. A parse
  # that fails is reported, never read as "nothing found".
  kex_class="$(printf '%s\n' "$kex" | LC_ALL=C awk '
    function gm(p, s,   pl, sl, pi, si, star, mark, pc) {
      pl = length(p); sl = length(s); pi = 1; si = 1; star = 0; mark = 0
      while (si <= sl) {
        pc = substr(p, pi, 1)
        if (pi <= pl && pc == "*") { star = pi; mark = si; pi++ }
        else if (pi <= pl && (pc == "?" || pc == substr(s, si, 1))) { pi++; si++ }
        else if (star) { pi = star + 1; mark++; si = mark }
        else return 0
      }
      while (pi <= pl && substr(p, pi, 1) == "*") pi++
      return pi > pl
    }
    function hyb(s) { return s ~ /mlkem|sntrup761/ }
    {
      split($0, f, ":"); loc = f[1] ":" f[2]
      t = $0; sub(/^[^:]*:[^:]*:/, "", t); t = tolower(t)
      if (!match(t, /kexalgorithms[ \t=]+/)) next
      v = substr(t, RSTART + RLENGTH); sub(/^[ \t]+/, "", v); sub(/^["\047]/, "", v); sub(/[ \t#].*$/, "", v); sub(/["\047]$/, "", v)
      c = substr(v, 1, 1)
      if (c == "+") next
      if (c == "-") {
        v = substr(v, 2); n = split(v, it, ",")
        for (i = 1; i <= n; i++)
          if (gm(it[i], "mlkem768x25519-sha256") || gm(it[i], "sntrup761x25519-sha512") || gm(it[i], "sntrup761x25519-sha512@openssh.com")) { print "REMOVED " loc; break }
        next
      }
      if (c == "^") v = substr(v, 2)
      if (!hyb(v)) { print "NOHYBRID " loc; next }
      split(v, a, ","); if (!hyb(a[1])) print "ORDER " loc
    }'; echo "@awk-status ${PIPESTATUS[1]}")"
  kex_awk_rc="$(printf '%s\n' "$kex_class" | sed -n 's/^@awk-status //p')"
  kex_classical="$(printf '%s\n' "$kex_class" | sed -n 's/^NOHYBRID //p')"
  kex_order="$(printf '%s\n' "$kex_class" | sed -n 's/^ORDER //p')"
  kex_removed="$(printf '%s\n' "$kex_class" | sed -n 's/^REMOVED //p')"
  if [[ -n "$kex_classical" ]]; then
    n=$(printf '%s\n' "$kex_classical" | wc -l | tr -d ' ')
    record "WARN" "P-363 SSH key exchange" "$n KexAlgorithms pin(s) with no post-quantum hybrid (mlkem768x25519-sha256, sntrup761x25519-sha512)" "$(printf '%s\n' "$kex_classical" | _pq_show)"
  fi
  if [[ -n "$kex_order" ]]; then
    n=$(printf '%s\n' "$kex_order" | wc -l | tr -d ' ')
    record "WARN" "P-363 SSH key-exchange order" "$n KexAlgorithms list(s) put a classical group before the post-quantum hybrid: the first group both sides support is negotiated, so the hybrid is never used" "$(printf '%s\n' "$kex_order" | _pq_show)"
  fi
  if [[ -n "$kex_removed" ]]; then
    n=$(printf '%s\n' "$kex_removed" | wc -l | tr -d ' ')
    record "WARN" "P-363 SSH hybrid removed" "$n KexAlgorithms line(s) start with - and remove the post-quantum hybrid from the defaults (by name or by a pattern that matches it): a classical group is negotiated instead" "$(printf '%s\n' "$kex_removed" | _pq_show)"
  fi
  if [[ "$kex_awk_rc" != "0" ]]; then
    record "WARN" "P-363 SSH key exchange" "could not classify the KexAlgorithms lines (the parser failed); the result is unknown, not clean" "$(printf '%s\n' "$kex" | _pq_show)"
  elif [[ -z "$kex_classical" && -z "$kex_order" && -z "$kex_removed" ]]; then
    record "PASS" "P-363 SSH key exchange" "KexAlgorithms keeps a post-quantum hybrid and lists it first, or only adds to the defaults"
  fi
fi

# ssh-keygen in scripts, workflows and Makefiles. OpenSSH has no post-quantum signature key type yet, so every key
# generated here is a forgery-class exposure to record in the inventory; fingerprinting (-l), known_hosts edits (-R)
# and public-key extraction (-y) generate nothing.
sshgen="$(_pq_scan 'ssh-keygen[^#]*[[:space:]]-t[[:space:]]*(rsa|dsa|ecdsa|ed25519)(-sk)?([^A-Za-z0-9-]|$)' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' || true)"
if [[ -n "$sshgen" ]]; then
  emitted=1
  n=$(printf '%s\n' "$sshgen" | wc -l | tr -d ' ')
  record "WARN" "P-363 SSH key generation" "$n ssh-keygen command(s) generate a classical key (rsa, dsa, ecdsa or ed25519): OpenSSH has no post-quantum signature key type yet, so these keys are a forgery-class exposure; record them in the crypto inventory and keep them short-lived" "$(printf '%s\n' "$sshgen" | _pq_show)"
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
