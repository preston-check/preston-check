#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-601
name: Kernel Hardening Parameters
description: Finds sysctl files that set a weakening value for the kernel parameters a hardened host depends on, after applying sysctl's own precedence (a later assignment replaces an earlier one; drop-ins under sysctl.d are applied in byte order and etc/sysctl.conf after them). Reports an explicit kernel.kptr_restrict, kernel.dmesg_restrict, kernel.unprivileged_bpf_disabled, kernel.yama.ptrace_scope, fs.protected_hardlinks or fs.protected_symlinks of 0, fs.suid_dumpable of 1 or 2, net.ipv4.conf.all.rp_filter or default.rp_filter of 0, net.ipv4.tcp_syncookies of 0, net.ipv4.conf.all or default.accept_redirects of 1, net.ipv4.conf.all.accept_source_route of 1, and net.ipv4.ip_forward of 1 unless the files declare a router, gateway, NAT, VPN, Kubernetes or container host. Keys written with slashes, with a leading dash, and with comments are read; a line with no equals sign is a parse problem, never a pass. Missing keys are not reported.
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
frameworks: CIS-v8:4.1, CIS-v8:4.8, PCI-DSS:4.0:2.2.1, PCI-DSS:4.0:1.4.1, NIST-CSF:2.0:PR.PS, ISO-27001:2022:8.9, ISO-27001:2022:8.20
cwe: 16, 1188
tags: security-rings,ring4-host
false_positive_rate: low
performance_class: fast
origin: The Security Rings Cookbook (written 2026-12-10), chapter 6 recipe 2, reports that a sysctl file states intent and the running kernel is what matters, and that the two drift apart when a file is not applied or a later drop-in overrides it; its hardened file sets twelve keys, and its own audit of a throwaway container's live kernel found five of them failing (kptr_restrict, unprivileged_bpf_disabled, rp_filter, ip_forward and a missing ptrace_scope). The parse rules (a later assignment wins, a leading dash, slash keys, # and ; comments) are the cookbook's reading of the sysctl documentation and were not re-run here. This check reads files, not a kernel.
PRESTON_META

echo "P-601: Kernel Hardening Parameters"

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

# --- fin-parse:begin (byte-identical in P-580..P-588; the family test enforces it)
# A parser that fails (awk error, unreadable file) must never read as "nothing found": the failure is
# remembered, no PASS or SKIP is recorded for the site that failed, and the check ends in a WARN that
# names the files the parser was given. Output is collected into the variable named by $1, and the
# parser's status never depends on a reader that exits early. Nothing large travels through the
# environment: a string over the OS limit makes exec fail with E2BIG, awk never runs, and the result
# reads as empty. File lists go on stdin.
#
# Filters inside $(...) pipelines run in subshells that cannot set a variable here, so a failing
# filter appends to a scratch file and _fin_site_end turns that into the site's result.
_FIN_PARSE_BAD=""
_FIN_SITE_OK=1
_fin_note_fail() { _FIN_SITE_OK=0; _FIN_PARSE_BAD="$_FIN_PARSE_BAD$1"$'\n'; }
_FIN_FAIL_FILE="$(mktemp "${TMPDIR:-/tmp}/fin-parse.XXXXXX" 2>/dev/null)" || _FIN_FAIL_FILE=""
[[ -n "$_FIN_FAIL_FILE" ]] || _fin_note_fail "$SRC"
_fin_awk() {
  local _o _rc
  _o="$(set -o pipefail; printf '%s\n' "$2" | tr '\n' '\0' | PFX="$SRC/" LC_ALL=C xargs -0 awk "$3" 2>/dev/null)"; _rc=$?
  _FIN_SITE_OK=1
  [[ "$_rc" -eq 0 ]] || _fin_note_fail "$2"
  printf -v "$1" '%s' "$_o"
}
_fin_filter() {
  LC_ALL=C awk "$@" && return 0
  [[ -z "$_FIN_FAIL_FILE" ]] || printf 'x\n' >> "$_FIN_FAIL_FILE"
  return 1
}
_fin_keep_listed() {
  { printf '%s\n@@FIN-HITS@@\n' "$1"; cat; } | _fin_filter -F: 'BEGIN { ph = 0 } ph == 0 { if ($0 == "@@FIN-HITS@@") ph = 1; else ok[$0] = 1; next } ($1 in ok)'
}
_fin_site_end() {
  [[ -n "$_FIN_FAIL_FILE" && -s "$_FIN_FAIL_FILE" ]] || return 0
  : > "$_FIN_FAIL_FILE"
  _fin_note_fail "$1"
}
_fin_parse_report() {
  _fin_site_end "$SRC"
  [[ -z "$_FIN_FAIL_FILE" ]] || rm -f "$_FIN_FAIL_FILE"
  [[ -n "$_FIN_PARSE_BAD" ]] || return 0
  record "WARN" "$1 Parser coverage" "A file could not be parsed (awk failed); findings above may be incomplete" "$(printf '%s\n' "$_FIN_PARSE_BAD" | sed '/^$/d;s/$/:1/' | _pq_show)"
}
# --- fin-parse:end

# What this judges, and what it does not. Only an explicit weak value after sysctl's precedence is reported; a missing
# key is never reported (the kernel's or distribution's default is not in a repository), so a clean result is not
# "hardened". kernel.kptr_restrict = 1 is not reported: the cookbook's baseline wants 2, and 0 is the finding.
# kernel.yama.ptrace_scope = 0 is a finding where the Yama module exists; on a kernel without it the key cannot be
# set at all (the cookbook's own run), which a file cannot show. The files are read, not the running kernel: feed
# sysctl -a output through a file to audit applied values.
#
# Files: *.conf whose path (relative to the scan root) contains "sysctl", including sysctl.conf and sysctl.d drop-ins.
# A file counts as a sysctl file only if it holds a line that looks like a kernel, net, fs or vm key followed by an
# assignment (or by a bare number, which is a malformed assignment worth reporting), so an unrelated .conf under such a
# path is ignored; the awk program reads each file itself, which means an unreadable file is
# reported, and names arrive as data on stdin, never inside the program or the environment.
AWK_SYSCTL='
function emit(kind, loc, detail) { printf "%s\t%s\t%s\n", kind, loc, detail }
function clear() { split("", val); split("", vloc); rtr = 0 }
function chk(k, re) { if ((k in val) && val[k] ~ re) emit("WEAK", vloc[k], k) }
function finish() {
  chk("kernel.kptr_restrict", "^0$")
  chk("kernel.dmesg_restrict", "^0$")
  chk("kernel.unprivileged_bpf_disabled", "^0$")
  chk("kernel.yama.ptrace_scope", "^0$")
  chk("fs.protected_hardlinks", "^0$")
  chk("fs.protected_symlinks", "^0$")
  chk("fs.suid_dumpable", "^[12]$")
  chk("net.ipv4.conf.all.rp_filter", "^0$")
  chk("net.ipv4.conf.default.rp_filter", "^0$")
  chk("net.ipv4.tcp_syncookies", "^0$")
  chk("net.ipv4.conf.all.accept_redirects", "^1$")
  chk("net.ipv4.conf.default.accept_redirects", "^1$")
  chk("net.ipv4.conf.all.accept_source_route", "^1$")
  if (!rtr) chk("net.ipv4.ip_forward", "^1$")
  clear()
}
function procfile(f, rel,   line, nb, rc, i, t, p, k, v, loc, isrel) {
  nb = 0; split("", buf)
  while ((rc = (getline line < f)) > 0) { nb++; buf[nb] = line }
  if (rc < 0) { emit("UNREAD", f, ""); close(f); return }
  close(f)
  isrel = 0
  for (i = 1; i <= nb; i++) {
    t = buf[i]; sub(/^[ \t]+/, "", t)
    if (t ~ /^-?(kernel|net|fs|vm)[.\/][A-Za-z0-9_.\/-]*([ \t]*=|[ \t]+-?[0-9])/) { isrel = 1; break }
  }
  if (!isrel) return
  emit("FILE", f, "")
  if (tolower(rel) ~ /(^|[^a-z0-9])(router|gateway|nat|vpn|wireguard|kube[a-z]*|k8s|docker|container[a-z]*|forward[a-z]*)([^a-z0-9]|$)/) rtr = 1
  for (i = 1; i <= nb; i++) {
    loc = f ":" i
    t = buf[i]; sub(/\r$/, "", t); sub(/^[ \t]+/, "", t)
    if (t == "") continue
    if (t ~ /^[#;]/) { if (tolower(t) ~ /(^|[^a-z0-9])(router|gateway|nat|vpn|wireguard|kube[a-z]*|k8s|docker|container[a-z]*|forward[a-z]*)([^a-z0-9]|$)/) rtr = 1; continue }
    if (t ~ /^\{[%#]/) continue
    p = index(t, "=")
    if (p == 0) { emit("PARSE", loc, ""); continue }
    k = substr(t, 1, p - 1); v = substr(t, p + 1)
    sub(/[ \t]+$/, "", k); sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v)
    sub(/^-/, "", k); gsub(/\//, ".", k)
    val[k] = v; vloc[k] = loc
  }
}
BEGIN { FS = "\t" }
$1 == "S" { pfx = $2; next }
$1 == "F" {
  rel = $2
  if (index(rel, pfx) == 1) rel = substr(rel, length(pfx) + 1)
  if (index(tolower(rel), "sysctl") == 0) next
  key = $2
  if ($2 ~ /\/sysctl\.d\/[^\/]*$/) { sub(/\/sysctl\.d\/[^\/]*$/, "", key); kind = "d" }
  else if ($2 ~ /\/sysctl\.conf$/) { sub(/\/[^\/]*$/, "", key); kind = "c" }
  else { sub(/\/[^\/]*$/, "", key); kind = "o" }
  if (!(key in kseen)) { kseen[key] = 1; korder[++nk] = key }
  if (kind == "d") { dn[key]++; dl[key, dn[key]] = $2; dr[key, dn[key]] = rel }
  else if (kind == "o") { on[key]++; ol[key, on[key]] = $2; or_[key, on[key]] = rel }
  else { cl[key] = $2; cr[key] = rel }
  next
}
END {
  for (g = 1; g <= nk; g++) {
    key = korder[g]; clear()
    for (i = 1; i <= dn[key]; i++) procfile(dl[key, i], dr[key, i])
    for (i = 1; i <= on[key]; i++) procfile(ol[key, i], or_[key, i])
    if (key in cl) procfile(cl[key], cr[key])
    finish()
  }
}'

# Candidate files are listed by name only (no content filter), so a file that cannot be read still reaches the parser,
# which reports it instead of letting it vanish.
_p601_list() {
  local _var="$1" _o _rc a first=1
  local -a prune=() names=()
  shift
  for a in "${_PQ_XD[@]}"; do prune+=(-name "${a#--exclude-dir=}" -prune -o); done
  for a in "$@"; do [[ "$first" -eq 1 ]] || names+=(-o); names+=(-name "$a"); first=0; done
  _o="$(find "$SRC" -mindepth 1 "${prune[@]}" -type f \( "${names[@]}" \) -print 2>/dev/null \
    | SKIP="$_PQ_SKIP" PFX="$SRC/" awk '{ r = $0; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1); if (r !~ ENVIRON["SKIP"]) print }' \
    | LC_ALL=C sort; echo "@rc=${PIPESTATUS[1]}")"
  _rc="${_o##*@rc=}"
  [[ "$_rc" == "0" ]] || _fin_note_fail "$SRC"
  printf -v "$_var" '%s' "${_o%@rc=*}"
}
_p601_all=""
_p601_list _p601_all '*.conf'

_p601_tab=$'\t'
_p601_in="S${_p601_tab}${SRC}/"$'\n'
while IFS= read -r _p601_f; do [[ -n "$_p601_f" ]] && _p601_in="${_p601_in}F${_p601_tab}${_p601_f}"$'\n'; done <<< "$_p601_all"

_p601_o="$(LC_ALL=C awk "$AWK_SYSCTL" <<< "$_p601_in"; echo "@rc=$?")"
_p601_rc="${_p601_o##*@rc=}"; _p601_out="${_p601_o%@rc=*}"
[[ "$_p601_rc" == "0" ]] || _fin_note_fail "$SRC"
while IFS= read -r _p601_u; do
  [[ -n "$_p601_u" ]] && _fin_note_fail "$(printf '%s\n' "$_p601_u" | cut -f2)"
done <<< "$(printf '%s\n' "$_p601_out" | grep -E "^(UNREAD|PARSE)${_p601_tab}" || true)"

_p601_weak="$(printf '%s\n' "$_p601_out" | grep "^WEAK${_p601_tab}" | cut -f2 | LC_ALL=C sort -u || true)"
_p601_keys="$(printf '%s\n' "$_p601_out" | grep "^WEAK${_p601_tab}" | cut -f3 | LC_ALL=C sort -u | tr '\n' ' ' | sed 's/ $//')"
_p601_files=$(printf '%s\n' "$_p601_out" | grep -c "^FILE${_p601_tab}" || true)

if [[ -n "$_p601_weak" ]]; then
  n=$(printf '%s\n' "$_p601_weak" | grep -c .)
  record "WARN" "P-601 Kernel hardening parameters" "$n explicit weak value(s) after sysctl precedence (${_p601_keys}): these keys limit what hostile code can learn and reach once it runs" "$(printf '%s\n' "$_p601_weak" | _pq_show)"
elif [[ -z "$_FIN_PARSE_BAD" ]]; then
  if [[ "$_p601_files" -gt 0 ]]; then
    record "PASS" "P-601 Kernel hardening parameters" "$_p601_files sysctl file(s) read; no explicit weak value among the audited keys (a missing key is not judged)"
  else
    record "SKIP" "P-601 Kernel hardening parameters" "No sysctl configuration found"
  fi
fi

_fin_parse_report "P-601"
