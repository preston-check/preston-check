#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-602
name: Service Sandbox (systemd)
description: Reads systemd service units and their drop-ins and reports what the files state about the service's sandbox. A service that runs as root (no User=, or User=root) with fewer than five of the sandbox directives in effect (NoNewPrivileges, ProtectSystem, ProtectHome, PrivateTmp, PrivateDevices, the ProtectKernel* and ProtectControlGroups family, RestrictNamespaces, RestrictAddressFamilies, SystemCallFilter, CapabilityBoundingSet and others); a sandbox directive explicitly turned off, or a CapabilityBoundingSet that is a deny-list (it grants every capability not named); a drop-in that weakens a hardened main unit or clears its system-call filter, applying systemd's own precedence (the last scalar assignment wins, an empty assignment to a list directive clears it); and lines systemd ignores, so that the file does not say what it appears to say: a section or directive name in the wrong case, a quoted value on a directive whose parser rejects quotes, an invalid or empty value, a trailing comment on a value. Directives that are merely absent are not reported beyond the count rule, because the distribution or the image may supply them and a file cannot show that.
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
frameworks: CIS-v8:4.1, CIS-v8:4.8, PCI-DSS:4.0:2.2.1, PCI-DSS:4.0:2.2.4, NIST-CSF:2.0:PR.PS, ISO-27001:2022:8.9, ISO-27001:2022:8.20
cwe: 250, 732
tags: security-rings,ring4-host
false_positive_rate: medium
performance_class: fast
origin: Security Rings Cookbook (2026-12-10), chapter 6 recipe 3 (sandboxing a service with systemd), as reported by that cookbook: a service running as an ordinary user with every capability, the whole file system visible and every system call available gives code execution inside it most of what the host has; the 2026 Verizon DBIR figure it cites (exploitation is the commonest initial access, 31 percent) is its own and was not checked here. The parsing rules (only [Service] counts, the last scalar wins, an empty assignment clears a list, wrong-case names and quoted values are ignored) are the cookbook's measurements with systemd-analyze on systemd 257; they were re-run here on Debian stable with systemd 257.13, including which directives reject quotes (all booleans, DynamicUser, ProtectSystem, ProtectHome, ProtectProc, ProcSubset, RestrictNamespaces, SystemCallFilter, UMask; not RestrictAddressFamilies, SystemCallArchitectures, CapabilityBoundingSet or AmbientCapabilities) and that enum values are case-sensitive while booleans are not.
PRESTON_META

echo "P-602: Service Sandbox (systemd)"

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

# The unit files are read by the awk program itself (getline), so a unit and its drop-ins are seen by one process and
# its state cannot be split across xargs batches. The list goes on stdin, never the environment, and a parser that
# fails is remembered exactly as _fin_awk remembers it.
_rg_list_awk() {
  local _o _rc
  _o="$(printf '%s\n' "$2" | LC_ALL=C awk "$3" 2>/dev/null; echo "@rc ${PIPESTATUS[1]}")"
  _rc="$(printf '%s\n' "$_o" | sed -n 's/^@rc //p')"
  _FIN_SITE_OK=1
  [[ "$_rc" == "0" ]] || _fin_note_fail "$2"
  _o="$(printf '%s\n' "$_o" | sed '/^@rc /d')"
  printf -v "$1" '%s' "$_o"
}

# Reviewed alongside P-603 for the same failure classes (attached short-flag values, prefix allowlists, YAML flow style,
# YAML anchors and comments). None applies: a unit is INI, not YAML or a command line, there is no expansion allowlist, and
# comments are handled by systemd's own rule below (a full-line # or ; is skipped, a trailing comment invalidates the value).
# systemd's own rules, which the cookbook measured and this check re-ran on systemd 257.13:
#  - only the [Service] section counts (a User=root under [Install] is ignored); section and directive names are
#    case-sensitive ([service] and nonewprivileges= are ignored); an assignment before any section is ignored;
#  - the last scalar assignment wins across the unit and its drop-ins (X.service.d/*.conf, in byte order); an empty
#    assignment to a list directive resets it (SystemCallFilter= removes the filter, CapabilityBoundingSet= leaves an
#    empty set, which is the strongest); an empty assignment to a boolean or enum is a parse failure and is ignored;
#  - booleans accept 1 yes y true t on and 0 no n false f off in any case; enums (ProtectSystem=strict) are
#    case-sensitive; a trailing comment is part of the value and invalidates it; a trailing backslash continues the line;
#  - quotes are rejected by every boolean, DynamicUser, ProtectSystem, ProtectHome, ProtectProc, ProcSubset,
#    RestrictNamespaces, UMask and SystemCallFilter (the quote stays in the name), and User keeps them in the name; the
#    list directives RestrictAddressFamilies, SystemCallArchitectures, CapabilityBoundingSet and AmbientCapabilities
#    accept them.
# Output: KIND file:line, KIND being ROOT, WEAK, DROPIN or IGNORED; a file that cannot be read exits 2.
AWK_UNITS='
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
function isbool(v,   w) { w = tolower(v); return (w == "1" || w == "yes" || w == "y" || w == "true" || w == "t" || w == "on" || w == "0" || w == "no" || w == "n" || w == "false" || w == "f" || w == "off") }
function istrue(v,   w) { w = tolower(v); return (w == "1" || w == "yes" || w == "y" || w == "true" || w == "t" || w == "on") }
function validns(v,   n, a, i, w) {
  if (v == "") return 0
  if (isbool(v)) return 1
  n = split(v, a, /[ \t]+/)
  for (i = 1; i <= n; i++) {
    w = a[i]; sub(/^~/, "", w)
    if (w == "") continue
    if (w != "cgroup" && w != "ipc" && w != "net" && w != "mnt" && w != "pid" && w != "user" && w != "uts" && w != "time") return 0
  }
  return 1
}
function valid(c, v) {
  if (ty[c] == "b") return isbool(v)
  if (c == "ProtectSystem") return (isbool(v) || v == "full" || v == "strict")
  if (c == "ProtectHome") return (isbool(v) || v == "read-only" || v == "tmpfs")
  if (c == "ProtectProc") return (v == "default" || v == "noaccess" || v == "invisible" || v == "ptraceable")
  if (c == "ProcSubset") return (v == "all" || v == "pid")
  if (c == "UMask") return (v ~ /^[0-7][0-7]?[0-7]?[0-7]?$/)
  if (c == "RestrictNamespaces") return validns(v)
  return 1
}
function hard(c, v) {
  if (ty[c] == "b") return istrue(v)
  if (c == "ProtectSystem") return (istrue(v) || v == "full" || v == "strict")
  if (c == "ProtectHome") return (istrue(v) || v == "read-only" || v == "tmpfs")
  if (c == "ProtectProc") return (v == "invisible" || v == "noaccess" || v == "ptraceable")
  if (c == "ProcSubset") return (v == "pid")
  if (c == "RestrictNamespaces") return (istrue(v) || (v != "" && !isbool(v)))
  if (c == "UMask") return (v ~ /7$/)
  if (c == "CapabilityBoundingSet") return (substr(v, 1, 1) != "~")
  if (c == "User") return (v != "" && v != "root" && v != "0")
  return (v != "")
}
function weakv(c, v) {
  if (wb[c]) return (isbool(v) && !istrue(v))
  if (c == "CapabilityBoundingSet") return (substr(v, 1, 1) == "~")
  return 0
}
function assign(c, val, f, ln, drop,   oh) {
  if (qs[c] && val ~ /["\047]/) { print "IGNORED " f ":" ln; return }
  if (!valid(c, val)) { print "IGNORED " f ":" ln; return }
  if (c == "ExecStart") { if (val == "") hasexec = 0; else if (!hasexec) { hasexec = 1; execloc = f ":" ln } return }
  oh = (S[c] && hard(c, V[c]))
  S[c] = 1; V[c] = val; LOC[c] = f ":" ln
  WD[c] = (drop && oh && !hard(c, val))
}
function proc(t, L, f, drop,   name, eq, key, val, lk, c) {
  t = trim(t)
  if (t == "") return
  if (substr(t, 1, 1) == "[") {
    if (t !~ /\]$/) { insect = 0; return }
    name = substr(t, 2, length(t) - 2)
    insect = (name == "Service")
    if (!insect && tolower(name) == "service") print "IGNORED " f ":" L
    return
  }
  if (!insect) return
  eq = index(t, "="); if (eq == 0) return
  key = trim(substr(t, 1, eq - 1)); val = trim(substr(t, eq + 1))
  lk = tolower(key)
  if (!(lk in canon)) return
  c = canon[lk]
  if (c != key) { print "IGNORED " f ":" L; return }
  assign(c, val, f, L, drop)
}
function rd(f, drop,   r, line, ln, st, t, cont, buf, bln, L) {
  insect = 0; ln = 0; cont = 0
  while ((r = (getline line < f)) > 0) {
    ln++
    sub(/\r$/, "", line)
    st = line; sub(/^[ \t]+/, "", st)
    if (substr(st, 1, 1) == "#" || substr(st, 1, 1) == ";") continue
    if (!cont && st == "") continue
    if (line ~ /\\$/) { t = line; sub(/\\$/, " ", t); if (!cont) { buf = t; bln = ln } else buf = buf t; cont = 1; continue }
    if (cont) { t = buf line; L = bln; cont = 0 } else { t = line; L = ln }
    proc(t, L, f, drop)
  }
  if (r < 0) bad = 1
  if (cont) proc(buf, bln, f, drop)
  close(f)
}
function finish(userunit,   c, n, i, ru) {
  for (c in S) {
    if (weakv(c, V[c])) print (WD[c] ? "DROPIN " : "WEAK ") LOC[c]
    else if (c == "SystemCallFilter" && V[c] == "" && WD[c]) print "DROPIN " LOC[c]
  }
  n = 0
  for (i = 1; i <= nsb; i++) { c = sb[i]; if (S[c] && hard(c, V[c])) n++ }
  ru = !(S["DynamicUser"] && hard("DynamicUser", V["DynamicUser"])) && (!S["User"] || !hard("User", V["User"]))
  if (hasexec && ru && n < 5 && !userunit) print "ROOT " execloc
  for (c in S) { delete S[c]; delete V[c]; delete LOC[c]; delete WD[c] }
  hasexec = 0; execloc = ""
}
BEGIN {
  nb = split("NoNewPrivileges PrivateTmp PrivateDevices ProtectKernelTunables ProtectKernelModules ProtectKernelLogs ProtectControlGroups ProtectClock ProtectHostname LockPersonality MemoryDenyWriteExecute RestrictRealtime RestrictSUIDSGID RemoveIPC DynamicUser", a, " ")
  for (i = 1; i <= nb; i++) { canon[tolower(a[i])] = a[i]; ty[a[i]] = "b"; qs[a[i]] = 1 }
  ne = split("ProtectSystem ProtectHome ProtectProc ProcSubset RestrictNamespaces UMask", a, " ")
  for (i = 1; i <= ne; i++) { canon[tolower(a[i])] = a[i]; ty[a[i]] = "e"; qs[a[i]] = 1 }
  nl = split("RestrictAddressFamilies SystemCallFilter SystemCallArchitectures CapabilityBoundingSet AmbientCapabilities", a, " ")
  for (i = 1; i <= nl; i++) { canon[tolower(a[i])] = a[i]; ty[a[i]] = "l" }
  qs["SystemCallFilter"] = 1
  canon["user"] = "User"; ty["User"] = "u"; qs["User"] = 1
  canon["execstart"] = "ExecStart"; ty["ExecStart"] = "x"
  nw = split("NoNewPrivileges PrivateTmp PrivateDevices ProtectKernelTunables ProtectKernelModules ProtectControlGroups RestrictSUIDSGID LockPersonality ProtectSystem ProtectHome", a, " ")
  for (i = 1; i <= nw; i++) wb[a[i]] = 1
  nsb = split("NoNewPrivileges PrivateTmp PrivateDevices ProtectKernelTunables ProtectKernelModules ProtectKernelLogs ProtectControlGroups ProtectClock ProtectHostname LockPersonality MemoryDenyWriteExecute RestrictRealtime RestrictSUIDSGID RemoveIPC ProtectSystem ProtectHome ProtectProc ProcSubset RestrictNamespaces RestrictAddressFamilies SystemCallFilter SystemCallArchitectures CapabilityBoundingSet UMask", sb, " ")
  bad = 0; nk = 0
}
{
  p = $0
  if (p == "") next
  if (p ~ /\.service\.d\/[^\/]*\.conf$/) { k = p; sub(/\.d\/[^\/]*$/, "", k); isd = 1 }
  else if (p ~ /\.service$/) { k = p; isd = 0 }
  else next
  if (!(k in seen)) { seen[k] = 1; ord[++nk] = k }
  if (isd) { gnd[k]++; gd[k, gnd[k]] = p } else gm[k] = p
}
END {
  for (i = 1; i <= nk; i++) {
    k = ord[i]
    if (k in gm) rd(gm[k], 0)
    for (j = 1; j <= gnd[k]; j++) rd(gd[k, j], 1)
    finish(k ~ /(^|\/)systemd\/user\//)
  }
  exit (bad ? 2 : 0)
}
'

SD_FILES="$(_pq_files -i '\[service\]' --include='*.service' --include='*.conf' | grep -E '\.service(\.d/[^/]*\.conf)?$' || true)"
if [[ -z "$SD_FILES" ]]; then
  record "SKIP" "P-602 Service sandbox" "No systemd service unit found"
else
  sd_out=""; _rg_list_awk sd_out "$SD_FILES" "$AWK_UNITS"
  sd_root="$(printf '%s\n' "$sd_out" | sed -n 's/^ROOT //p' | LC_ALL=C sort -u)"
  sd_weak="$(printf '%s\n' "$sd_out" | sed -n 's/^WEAK //p' | LC_ALL=C sort -u)"
  sd_drop="$(printf '%s\n' "$sd_out" | sed -n 's/^DROPIN //p' | LC_ALL=C sort -u)"
  sd_ign="$(printf '%s\n' "$sd_out" | sed -n 's/^IGNORED //p' | LC_ALL=C sort -u)"
  if [[ -n "$sd_root" ]]; then
    n=$(printf '%s\n' "$sd_root" | wc -l | tr -d ' ')
    record "WARN" "P-602 Root service without a sandbox" "$n service(s) run as root with fewer than five sandbox directives in effect (NoNewPrivileges, ProtectSystem, PrivateTmp, CapabilityBoundingSet, SystemCallFilter and the others): code that runs inside the service has everything root has on the host" "$(printf '%s\n' "$sd_root" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-602 Root service without a sandbox" "No service runs as root with fewer than five sandbox directives in effect"
  fi
  if [[ -n "$sd_weak" ]]; then
    n=$(printf '%s\n' "$sd_weak" | wc -l | tr -d ' ')
    record "WARN" "P-602 Sandbox setting turned off" "$n sandbox directive(s) are explicitly turned off (NoNewPrivileges, PrivateTmp, PrivateDevices, ProtectKernel*, ProtectControlGroups, RestrictSUIDSGID, LockPersonality, ProtectSystem, ProtectHome set to no) or CapabilityBoundingSet is a deny-list, which grants every capability it does not name" "$(printf '%s\n' "$sd_weak" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-602 Sandbox setting turned off" "No sandbox directive is explicitly turned off and no capability deny-list is set"
  fi
  if [[ -n "$sd_drop" ]]; then
    n=$(printf '%s\n' "$sd_drop" | wc -l | tr -d ' ')
    record "WARN" "P-602 Drop-in weakens the unit" "$n drop-in assignment(s) undo a hardened setting of the main unit (the last scalar assignment wins, and an empty SystemCallFilter= removes the filter)" "$(printf '%s\n' "$sd_drop" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-602 Drop-in weakens the unit" "No drop-in undoes a hardened setting of its unit"
  fi
  if [[ -n "$sd_ign" ]]; then
    n=$(printf '%s\n' "$sd_ign" | wc -l | tr -d ' ')
    record "WARN" "P-602 Directive systemd ignores" "$n line(s) are ignored or rejected by systemd, so the unit does not say what it appears to say: a [service] or lower-case directive name, a quoted value on a directive that rejects quotes, an invalid or empty value, or a comment after a value" "$(printf '%s\n' "$sd_ign" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-602 Directive systemd ignores" "Every audited line says what systemd will read"
  fi
fi

_fin_parse_report "P-602"
