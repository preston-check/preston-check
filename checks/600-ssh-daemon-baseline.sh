#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-600
name: SSH Daemon Baseline
description: Finds sshd configuration whose effective value weakens remote access. It applies sshd's own precedence rather than reading lines in isolation: the first value of a keyword wins (within a file and across the drop-ins an Include reads, in the order the Include places them), AllowUsers and AllowGroups accumulate across lines and files, and a Match block overrides the global value for the connections it matches (and a Match in the main file swallows the lines after it, while one in an included file ends with that file). Reports an effective PasswordAuthentication, PermitEmptyPasswords or PermitRootLogin of yes (FAIL); keyboard-interactive authentication, root key login, X11, agent and TCP forwarding, more than four authentication attempts, a login grace time over 30 seconds or unlimited, reduced logging, and weak ciphers and MACs (WARN); a Match block that sets any of those; and an allow-list with an entry that matches every account or that holds only negations. Missing keys are not reported, and the post-quantum key-exchange order is P-363's.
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
frameworks: CIS-v8:4.1, CIS-v8:4.8, CIS-v8:12.3, PCI-DSS:4.0:2.2.1, PCI-DSS:4.0:8.3.1, NIST-CSF:2.0:PR.PS, NIST-CSF:2.0:PR.AA, ISO-27001:2022:8.9, ISO-27001:2022:8.5
cwe: 16, 287, 250
tags: security-rings,ring4-host
false_positive_rate: low
performance_class: fast
origin: The Security Rings Cookbook (written 2026-12-10), chapter 6 recipe 1, reports that three properties of sshd_config make a file that looks hardened behave otherwise (the first value wins, allow-lists accumulate, a Match block can weaken one address range) and reports an independent review that found an allow-list of "alice *" passing because one specific entry was enough. The cookbook's statements are its own; the precedence rules above were re-checked here against OpenSSH 10.0p2 with sshd -T, including a correction: a Match all block overrides an earlier global value and is not global.
PRESTON_META

echo "P-600: SSH Daemon Baseline"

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

# What this judges, and what it does not. The cookbook's own baseline requires an explicit setting for every key and
# refuses a file it cannot read. A scanner of arbitrary repositories cannot ask for explicit settings, because a
# missing key is usually the distribution's default and a default is not visible in a repository, so a missing key is
# never reported and a clean result is not "hardened". What is reported is an explicit weak value after sshd's
# precedence has been applied. Not modelled: an Include other than the one that reads sshd_config.d, an Include
# inside a Match block, and the position of drop-ins relative to a main file that does not Include them (those
# drop-ins are judged on their own, as intent). sshd accepts only yes and no for flags (RAN: "true" and "1" make it
# refuse the file), so only yes is weak.
#
# Files: sshd_config, sshd_config.* (templates and variants) and *.conf under a directory named sshd_config.d.
# One awk run reads the whole list (names arrive on stdin as data, never inside the program) and opens each file
# itself, so neither the number of files nor the length of their names can exhaust the argument or environment
# limit, and an unreadable file is reported instead of vanishing.
AWK_SSHD='
function emit(kind, loc, detail) { printf "%s\t%s\t%s\n", kind, loc, detail }
function wild(s,   t) { t = s; gsub(/[*?]/, "", t); return (s != "" && t == "") }
function anyuser(e,   p) {
  if (wild(e)) return 1
  p = index(e, "@")
  if (p > 0) return (wild(substr(e, 1, p - 1)) && wild(substr(e, p + 1)))
  return 0
}
function secs(v,   u, n) {
  if (v !~ /^[0-9]+[smhdwSMHDW]?$/) return -1
  u = tolower(substr(v, length(v), 1))
  if (u ~ /[0-9]/) return v + 0
  n = substr(v, 1, length(v) - 1) + 0
  if (u == "s") return n
  if (u == "m") return n * 60
  if (u == "h") return n * 3600
  if (u == "d") return n * 86400
  return n * 604800
}
function audited(kw) {
  return (kw == "passwordauthentication" || kw == "permitemptypasswords" || kw == "permitrootlogin" || kw == "kbdinteractiveauthentication" || \
          kw == "x11forwarding" || kw == "allowagentforwarding" || kw == "allowtcpforwarding" || kw == "maxauthtries" || kw == "logingracetime" || \
          kw == "loglevel" || kw == "ciphers" || kw == "macs")
}
function weakcode(kw, v,   first, n, a, i, t) {
  if (kw == "passwordauthentication" || kw == "permitemptypasswords") return (v == "yes") ? 2 : 0
  if (kw == "permitrootlogin") { if (v == "yes") return 2; if (v == "prohibit-password" || v == "without-password") return 1; return 0 }
  if (kw == "kbdinteractiveauthentication" || kw == "x11forwarding" || kw == "allowagentforwarding") return (v == "yes") ? 1 : 0
  if (kw == "allowtcpforwarding") return (v == "yes" || v == "all") ? 1 : 0
  if (kw == "maxauthtries") return (v ~ /^[0-9]+$/ && v + 0 > 4) ? 1 : 0
  if (kw == "logingracetime") { n = secs(v); return (n == 0 || n > 30) ? 1 : 0 }
  if (kw == "loglevel") return (v == "quiet" || v == "fatal" || v == "error") ? 1 : 0
  if (kw == "ciphers" || kw == "macs") {
    first = substr(v, 1, 1)
    if (first == "-") return 0
    if (first == "+" || first == "^") v = substr(v, 2)
    n = split(v, a, /[, ]+/)
    for (i = 1; i <= n; i++) {
      t = a[i]
      if (kw == "ciphers") { if (t ~ /-cbc/ || t ~ /^arcfour/) return 1 }
      else if (t ~ /^hmac-md5/ || t ~ /-96/ || t ~ /^umac-64/ || t ~ /^hmac-sha1($|-etm|@)/) return 1
    }
    return 0
  }
  return 0
}
function clear(   ) {
  split("", gseen); split("", gw); split("", gloc); split("", mseen); split("", mw); split("", mloc)
  split("", plain); split("", negn); split("", negloc)
  inmatch = 0; matchall = 0; matchloc = ""
}
function finish(   kw, w) {
  for (kw in gseen) {
    w = gw[kw]
    if (w > 0 && !((kw in mseen) && mw[kw] == 0)) emit((w == 2) ? "FAILAUTH" : "WEAK", gloc[kw], kw)
  }
  for (kw in mseen) if (mw[kw] > 0) emit("MATCH", mloc[kw], kw)
  for (kw in negn) if (negn[kw] > 0 && plain[kw] == 0) emit("ALLOW", negloc[kw], kw)
  clear()
}
function procfile(f,   line, t, kw, rest, loc, ln, rc, w, n, a, i, e, k, sm, sa, sl) {
  ln = 0
  while ((rc = (getline line < f)) > 0) {
    ln++; loc = f ":" ln
    sub(/\r$/, "", line)
    t = line; sub(/^[ \t]+/, "", t)
    if (t == "" || t ~ /^#/) continue
    kw = t; sub(/[ \t=].*$/, "", kw); kw = tolower(kw)
    rest = substr(t, length(kw) + 1)
    sub(/^[ \t]*=?[ \t]*/, "", rest); sub(/[ \t]+#.*$/, "", rest); sub(/[ \t]+$/, "", rest)
    gsub(/"/, "", rest); rest = tolower(rest)
    if (kw == "include") {
      if (rest ~ /sshd_config\.d/ && !incdone && depth == 0 && ndrop > 0) {
        incdone = 1; depth = 1; sm = inmatch; sa = matchall; sl = matchloc
        for (k = 1; k <= ndrop; k++) { inmatch = 0; matchall = 0; procfile(drops[k]) }
        inmatch = sm; matchall = sa; matchloc = sl; depth = 0
      }
      continue
    }
    if (kw == "match") {
      inmatch = 1; matchall = (rest ~ /^all([ \t]|$)/) ? 1 : 0; matchloc = loc
      continue
    }
    if (kw == "challengeresponseauthentication") kw = "kbdinteractiveauthentication"
    if (kw == "allowusers" || kw == "allowgroups") {
      if (inmatch) continue
      n = split(rest, a, /[ \t]+/)
      for (i = 1; i <= n; i++) {
        e = a[i]
        if (e == "") continue
        if (anyuser(e)) emit("ALLOW", loc, kw)
        if (substr(e, 1, 1) == "!") { negn[kw]++; if (negloc[kw] == "") negloc[kw] = loc }
        else plain[kw]++
      }
      continue
    }
    if (!audited(kw)) continue
    w = weakcode(kw, rest)
    if (!inmatch) { if (!(kw in gseen)) { gseen[kw] = 1; gw[kw] = w; gloc[kw] = loc } }
    else if (matchall) { if (!(kw in mseen)) { mseen[kw] = 1; mw[kw] = w; mloc[kw] = matchloc } }
    else if (w > 0) emit("MATCH", matchloc, kw)
  }
  if (rc < 0) emit("UNREAD", f, "")
  close(f)
}
BEGIN { FS = "\t" }
$1 == "M" { nm++; mains[nm] = $2; next }
$1 == "D" { nd++; alld[nd] = $2; next }
END {
  # Group by the directory that holds sshd_config: a drop-in belongs to the main file next to its sshd_config.d.
  for (i = 1; i <= nm; i++) { key = mains[i]; sub(/\/[^\/]*$/, "", key); if (!(key in kseen)) { kseen[key] = 1; korder[++nk] = key } }
  for (i = 1; i <= nd; i++) { key = alld[i]; sub(/\/sshd_config\.d\/[^\/]*$/, "", key); dn[key]++; dl[key, dn[key]] = alld[i]; if (!(key in kseen)) { kseen[key] = 1; korder[++nk] = key } }
  for (g = 1; g <= nk; g++) {
    key = korder[g]; ndrop = dn[key] + 0; split("", drops)
    for (k = 1; k <= ndrop; k++) drops[k] = dl[key, k]
    incdone = 0; depth = 0
    for (i = 1; i <= nm; i++) {
      k2 = mains[i]; sub(/\/[^\/]*$/, "", k2)
      if (k2 != key) continue
      clear(); procfile(mains[i]); finish()
    }
    if (ndrop > 0 && !incdone) {
      clear()
      for (k = 1; k <= ndrop; k++) { inmatch = 0; matchall = 0; procfile(drops[k]) }
      finish()
    }
  }
}'

# The files are listed by name only, with no content filter: a file the content grep of the shared lister could not
# read would vanish before the parser and read as "no sshd configuration". Here it reaches awk, which reports it.
_p600_list() {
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
_p600_all=""
_p600_list _p600_all 'sshd_config' 'sshd_config.*' '*.conf'
_p600_main="$(printf '%s\n' "$_p600_all" | grep -E '(^|/)sshd_config(\.[^/]*)?$' | grep -vE '/sshd_config\.d/' || true)"
_p600_drop="$(printf '%s\n' "$_p600_all" | grep -E '/sshd_config\.d/[^/]*\.conf$' || true)"

if [[ -z "$_p600_main" && -z "$_p600_drop" ]]; then
  record "SKIP" "P-600 SSH daemon baseline" "No sshd configuration found"
else
  _p600_in=""
  while IFS= read -r _p600_f; do [[ -n "$_p600_f" ]] && _p600_in="${_p600_in}M"$'\t'"${_p600_f}"$'\n'; done <<< "$_p600_main"
  while IFS= read -r _p600_f; do [[ -n "$_p600_f" ]] && _p600_in="${_p600_in}D"$'\t'"${_p600_f}"$'\n'; done <<< "$_p600_drop"
  _p600_n=$(printf '%s%s\n' "$_p600_main" "$_p600_drop" | grep -c . || true)

  # The classifier reads its input from a here-string (the same shell, so a failure is recorded) and its exit
  # status is kept: a parser that failed is never an empty result.
  _p600_out=""
  _p600_rc=0
  _p600_o="$(LC_ALL=C awk "$AWK_SSHD" <<< "$_p600_in"; echo "@rc=$?")"
  _p600_rc="${_p600_o##*@rc=}"; _p600_out="${_p600_o%@rc=*}"
  [[ "$_p600_rc" == "0" ]] || _fin_note_fail "$SRC"
  _p600_tab=$'\t'
  while IFS= read -r _p600_u; do
    [[ -n "$_p600_u" ]] && _fin_note_fail "$(printf '%s\n' "$_p600_u" | cut -f2)"
  done <<< "$(printf '%s\n' "$_p600_out" | grep "^UNREAD${_p600_tab}" || true)"

  _p600_pick() { printf '%s\n' "$_p600_out" | grep "^$1${_p600_tab}" | cut -f2 | LC_ALL=C sort -u || true; }
  _p600_fail="$(_p600_pick FAILAUTH)"
  _p600_weak="$(_p600_pick WEAK)"
  _p600_match="$(_p600_pick MATCH)"
  _p600_allow="$(_p600_pick ALLOW)"
  _p600_kws="$(printf '%s\n' "$_p600_out" | grep "^MATCH${_p600_tab}" | cut -f3 | LC_ALL=C sort -u | tr '\n' ' ' | sed 's/ $//')"

  _p600_any=0
  if [[ -n "$_p600_fail" ]]; then
    _p600_any=1
    n=$(printf '%s\n' "$_p600_fail" | grep -c .)
    record "FAIL" "P-600 SSH authentication open" "$n effective setting(s) leave SSH open to password login, empty passwords or root login (the value sshd would use after its precedence rules)" "$(printf '%s\n' "$_p600_fail" | _pq_show)"
  fi
  if [[ -n "$_p600_weak" ]]; then
    _p600_any=1
    n=$(printf '%s\n' "$_p600_weak" | grep -c .)
    record "WARN" "P-600 SSH daemon baseline" "$n effective setting(s) weaken SSH access: keyboard-interactive or root key login, X11, agent or TCP forwarding, many authentication attempts, a long login grace time, reduced logging, or a weak cipher or MAC" "$(printf '%s\n' "$_p600_weak" | _pq_show)"
  fi
  if [[ -n "$_p600_match" ]]; then
    _p600_any=1
    n=$(printf '%s\n' "$_p600_match" | grep -c .)
    record "WARN" "P-600 SSH Match block weakens a setting" "$n Match block(s) override the hardened global value for the connections they match (${_p600_kws}): a global line that reads hardened does not describe those connections" "$(printf '%s\n' "$_p600_match" | _pq_show)"
  fi
  if [[ -n "$_p600_allow" ]]; then
    _p600_any=1
    n=$(printf '%s\n' "$_p600_allow" | grep -c .)
    record "WARN" "P-600 SSH allow-list" "$n AllowUsers or AllowGroups line(s) hold an entry that matches every account or a list of negations only: allow-lists accumulate, so one such entry removes the restriction" "$(printf '%s\n' "$_p600_allow" | _pq_show)"
  fi
  if [[ "$_p600_any" -eq 0 && -z "$_FIN_PARSE_BAD" ]]; then
    record "PASS" "P-600 SSH daemon baseline" "$_p600_n sshd configuration file(s) read; no explicit weak effective setting (a missing key is not judged)"
  fi
fi

_fin_parse_report "P-600"
