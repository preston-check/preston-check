#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-600
name: SSH Daemon Baseline
description: Finds sshd configuration whose effective value weakens remote access. It applies sshd's own precedence rather than reading lines in isolation: the first value of a keyword wins (within a file and across the drop-ins an Include reads, in the order the Include places them), AllowUsers and AllowGroups accumulate across lines and files, and a Match block overrides the global value for the connections it matches (and a Match in the main file swallows the lines after it, while one in an included file ends with that file). Reports an effective PasswordAuthentication, PermitEmptyPasswords or PermitRootLogin of yes (FAIL); keyboard-interactive authentication, root key login, X11, agent and TCP forwarding, more than four authentication attempts, a login grace time over 30 seconds or unlimited, reduced logging, and weak ciphers and MACs (WARN); a Match block that sets any of those; and an allow-list with an entry that matches every account or that holds only negations. The keyword is read as sshd reads it (a quoted keyword is judged, a form sshd refuses is a parse problem). Missing keys are not reported, and the post-quantum key-exchange order is P-363's.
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
# drop-ins are judged on their own, as intent).
#
# Arguments are split the way sshd splits them (blanks and tabs separate, a single or double quote groups and may sit
# inside a word, a backslash escapes a quote, a backslash or a blank outside quotes, a hash at the start of an argument
# ends the line), and an audited keyword must then hold exactly one value sshd accepts. Anything else is a value sshd
# refuses (RAN: "true", "1", "on", a second argument, an unterminated quote each make it refuse the file) and so says
# nothing about what the host does: it is a parse problem, ends in the Parser coverage WARN and never in a PASS. The
# accepted values are yes and no for flags, yes/no/prohibit-password/without-password/forced-commands-only for
# PermitRootLogin, yes/no/all/local/remote for AllowTcpForwarding, a plain integer for MaxAuthTries, a sum of
# number-and-unit pairs for LoginGraceTime, the nine log level names for LogLevel and a comma separated list of lower
# case names (an optional leading + - or ^; empty entries are tolerated by sshd, RAN) for Ciphers and MACs. A Match that
# combines all with another criterion is refused by sshd and is a parse problem. AllowUsers and AllowGroups inside a Match block are judged on their own
# (a matching block replaces the global list for its connections, RAN) and reported at the Match line. A file that is
# selected but sets none of the audited things is a SKIP, never a PASS.
#
# The keyword is split off the way sshd splits it, by one function (kwsplit, over sd, the same algorithm as sshd's
# strdelim) used at the one place a keyword is compared; every keyword the check knows (Include, Match, AllowUsers,
# AllowGroups, the twelve audited keywords and the ChallengeResponseAuthentication alias) is compared only after it.
# RAN against OpenSSH 10.0p2 with sshd -T -f: a double quote is a delimiter, not a character of the word. "KW" yes,
# "KW"<TAB>yes, "KW"yes (no separator), "KW" "yes", leading blanks or a tab before the quoted word and a trailing comment
# are all honoured, in upper case too; a quote inside the word cuts it there, so Permit"RootLogin" is PermitRootLogin
# while Per"mit"RootLogin (the keyword Permit), "PermitRoot"Login (PermitRoot), PermitRootLogin" "yes (the keyword
# "PermitRootLogin " with a blank), "Permit RootLogin" and "KW"" yes (invalid quotes) are refused; after a quoted keyword
# the separator skipping of an unquoted one does not happen, so "KW"=yes and "KW" = yes hand sshd the value =yes and =,
# which it refuses, where KW = yes, KW=yes and KW =yes are honoured and KW==yes is refused; an empty first token is
# skipped once (leading blanks, a leading =, "" and ""KW are all skipped, so =KW yes and "" KW yes are honoured and
# "" "" KW yes is ignored); a quote with no partner at the start of a line makes sshd ignore the whole line without a
# word; a keyword that starts with # after unquoting is a comment; single quotes are not delimiters, so 'KW' yes is
# refused; blanks, tabs and a form feed at the end of a line are stripped. The check follows each of these. A keyword it
# does not know is skipped as before (the list of sshd keywords varies by version, and DenyUsers and the like are not
# audited), except that a keyword sshd would refuse because of a quote (one cut by a quote, glued to text after its
# closing quote, holding a blank or a single quote) and a quote with no partner are parse problems, so such a file can
# never be a PASS. A line that sshd refuses for another reason is already a parse problem through its value.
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
# The arguments of a line the way sshd splits them: blanks and tabs separate, a quote of either kind groups up to the
# same quote and may sit anywhere in a word, a backslash before a quote or a backslash (or, outside quotes, a blank)
# is dropped, and a hash at the start of an argument ends the line. Arguments land in targ[1..n]; the count is
# returned, or -1 for a quote that is never closed.
function tokenise(s,   n, i, len, c, nx, q, cur) {
  n = 0; i = 1; len = length(s); split("", targ)
  while (i <= len) {
    c = substr(s, i, 1)
    if (c == " " || c == "\t") { i++; continue }
    if (c == "#") break
    q = ""; cur = ""
    while (i <= len) {
      c = substr(s, i, 1)
      if (c == "\\") {
        nx = substr(s, i + 1, 1)
        if (nx == SQ || nx == "\"" || nx == "\\" || (q == "" && nx == " ")) { cur = cur nx; i += 2 }
        else { cur = cur c; i++ }
        continue
      }
      if (q == "" && (c == " " || c == "\t")) break
      if (q == "" && (c == "\"" || c == SQ)) { q = c; i++; continue }
      if (q != "" && c == q) { q = ""; i++; continue }
      cur = cur c; i++
    }
    if (q != "") return -1
    targ[++n] = cur
  }
  return n
}
# One token of a line the way strdelim in sshd cuts it: the first of blank, tab, carriage return, double quote or = ends
# the word. A double quote at that point removes itself and runs to the next double quote, so the token is the text
# before the quote joined to the text inside it (no partner: sshd ignores the line, return 0), and nothing is skipped
# after the closing quote but blanks. Any other end skips the blanks after it and then one = (unless the word itself
# ended at an =) and the blanks after that. sd_tok is the token, sd_rest what follows, and sd_q 0 when no quote was used,
# 1 for a quote that wraps the whole word, 2 for a quote inside it or text glued to the closing quote.
function sd(s,   i, c, j, r, w, g) {
  sd_q = 0
  if (!match(s, /[ \t\r"=]/)) { sd_tok = s; sd_rest = ""; return 1 }
  i = RSTART; c = substr(s, i, 1)
  if (c == "\"") {
    r = substr(s, i + 1); j = index(r, "\"")
    if (j == 0) return 0
    sd_tok = substr(s, 1, i - 1) substr(r, 1, j - 1)
    r = substr(r, j + 1)
    g = (r != "" && substr(r, 1, 1) !~ /[ \t\r]/)
    sub(/^[ \t\r]+/, "", r)
    sd_rest = r; sd_q = (i > 1 || g) ? 2 : 1
    return 1
  }
  w = (c == "=")
  sd_tok = substr(s, 1, i - 1)
  r = substr(s, i + 1); sub(/^[ \t\r]+/, "", r)
  if (!w && substr(r, 1, 1) == "=") { r = substr(r, 2); sub(/^[ \t\r]+/, "", r) }
  sd_rest = r
  return 1
}
# The keyword of a line and what follows it, as sshd reads them: kwtok and kwrest, kwq from sd. An empty first token is
# skipped once. Returns 1 for a keyword, 0 when sshd ignores the line (nothing there, or a comment), -1 for a quote with
# no partner (sshd ignores the line without saying so; the check does not).
function kwsplit(s) {
  if (!sd(s)) return -1
  if (sd_tok == "") { if (!sd(sd_rest)) return -1 }
  if (sd_tok == "" || substr(sd_tok, 1, 1) == "#") return 0
  kwtok = sd_tok; kwrest = sd_rest; kwq = sd_q
  return 1
}
# A time as sshd reads it: pairs of digits and an optional unit (s m h d w) that are summed, a bare number being
# seconds. Returns the total in seconds or -1 when it is not a time.
function secs(v,   n, u, d, tot) {
  if (v == "") return -1
  tot = 0
  while (v != "") {
    if (!match(v, /^[0-9]+/)) return -1
    n = substr(v, 1, RLENGTH) + 0; v = substr(v, RLENGTH + 1); d = 1
    if (v != "") {
      u = substr(v, 1, 1); v = substr(v, 2)
      if (u == "m") d = 60
      else if (u == "h") d = 3600
      else if (u == "d") d = 86400
      else if (u == "w") d = 604800
      else if (u != "s") return -1
    }
    tot += n * d
  }
  return tot
}
function audited(kw) {
  return (kw == "passwordauthentication" || kw == "permitemptypasswords" || kw == "permitrootlogin" || kw == "kbdinteractiveauthentication" || \
          kw == "x11forwarding" || kw == "allowagentforwarding" || kw == "allowtcpforwarding" || kw == "maxauthtries" || kw == "logingracetime" || \
          kw == "loglevel" || kw == "ciphers" || kw == "macs")
}
# 2: open authentication, 1: weakened, 0: fine, -1: a value sshd does not accept (the file would be refused). Cipher and
# MAC names are case sensitive to sshd (RAN), so they arrive as written; every other value arrives in lower case.
function weakcode(kw, v,   first, n, a, i, t) {
  if (kw == "passwordauthentication" || kw == "permitemptypasswords") { if (v == "yes") return 2; return (v == "no") ? 0 : -1 }
  if (kw == "kbdinteractiveauthentication" || kw == "x11forwarding" || kw == "allowagentforwarding") { if (v == "yes") return 1; return (v == "no") ? 0 : -1 }
  if (kw == "permitrootlogin") {
    if (v == "yes") return 2
    if (v == "prohibit-password" || v == "without-password") return 1
    return (v == "no" || v == "forced-commands-only") ? 0 : -1
  }
  if (kw == "allowtcpforwarding") {
    if (v == "yes" || v == "all") return 1
    return (v == "no" || v == "local" || v == "remote") ? 0 : -1
  }
  if (kw == "maxauthtries") { if (v !~ /^[+]?[0-9]+$/) return -1; return (v + 0 > 4) ? 1 : 0 }
  if (kw == "logingracetime") { n = secs(v); if (n < 0) return -1; return (n == 0 || n > 30) ? 1 : 0 }
  if (kw == "loglevel") {
    if (v == "quiet" || v == "fatal" || v == "error") return 1
    return (v == "info" || v == "verbose" || v == "debug" || v == "debug1" || v == "debug2" || v == "debug3") ? 0 : -1
  }
  first = substr(v, 1, 1)
  if (first == "-" || first == "+" || first == "^") v = substr(v, 2)
  if (v !~ /^[a-z0-9@._*?,-]+$/ || v !~ /[a-z0-9@._*?-]/) return -1
  if (first == "-") return 0
  n = split(v, a, ",")
  for (i = 1; i <= n; i++) {
    t = a[i]
    if (t == "") continue
    if (kw == "ciphers") { if (t ~ /-cbc/ || t ~ /^arcfour/) return 1 }
    else if (t ~ /^hmac-md5/ || t ~ /-96/ || t ~ /^umac-64/ || t ~ /^hmac-sha1($|-etm|@)/) return 1
  }
  return 0
}
function clear(   ) {
  split("", gseen); split("", gw); split("", gloc); split("", mseen); split("", mw); split("", mloc)
  split("", plain); split("", negn); split("", negloc); split("", bp); split("", bn)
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
# A Match block ends with the next Match line or with the file that holds it. Its allow-lists replace the global ones for
# the connections it matches (RAN), so each block is judged on its own and never joins the global accumulation.
function endblock(d,   j, kw) {
  if (!inmatch) return
  for (j = 1; j <= 2; j++) {
    kw = (j == 1) ? "allowusers" : "allowgroups"
    if (bn[d, kw] > 0 && bp[d, kw] == 0) emit("ALLOW", matchloc, kw)
    bn[d, kw] = 0; bp[d, kw] = 0
  }
}
function procfile(f,   line, t, kw, kr, rest, loc, ln, rc, w, n, i, e, k, sm, sa, sl, hit) {
  ln = 0
  while ((rc = (getline line < f)) > 0) {
    ln++; loc = f ":" ln
    t = line; sub(TRAIL, "", t); sub(/^[ \t]+/, "", t)
    if (t == "" || t ~ /^#/) continue
    kr = kwsplit(t)
    if (kr < 0) { emit("PARSE", loc, "quote"); continue }
    if (kr == 0) continue
    kw = tolower(kwtok); rest = kwrest
    if (kw == "challengeresponseauthentication") kw = "kbdinteractiveauthentication"
    if (!(kw == "include" || kw == "match" || kw == "allowusers" || kw == "allowgroups" || audited(kw))) {
      if (kwq == 2 || index(kw, SQ) > 0 || index(kw, " ") > 0 || index(kw, "\t") > 0) emit("PARSE", loc, "keyword")
      continue
    }
    # A line over 64 KiB is not split (the cost grows with the square of its length in some awks): a parse problem.
    n = (length(rest) > 65536) ? -2 : tokenise(rest)
    if (kw == "match") {
      endblock(depth)
      inmatch = 1; matchloc = loc
      matchall = (n == 1 && tolower(targ[1]) == "all") ? 1 : 0
      if (n < 1) emit("PARSE", loc, kw)
      for (i = 1; i <= n && n > 1; i++) if (tolower(targ[i]) == "all") { emit("PARSE", loc, kw); break }
      continue
    }
    if (n < 1) { emit("PARSE", loc, kw); continue }
    if (kw == "include") {
      hit = 0
      for (i = 1; i <= n; i++) if (tolower(targ[i]) ~ /sshd_config\.d/) hit = 1
      if (hit && !incdone && depth == 0 && ndrop > 0) {
        incdone = 1; depth = 1; sm = inmatch; sa = matchall; sl = matchloc
        for (k = 1; k <= ndrop; k++) { inmatch = 0; matchall = 0; procfile(drops[k]) }
        inmatch = sm; matchall = sa; matchloc = sl; depth = 0
      }
      continue
    }
    if (kw == "allowusers" || kw == "allowgroups") {
      emit("JUDGED", loc, kw)
      for (i = 1; i <= n; i++) {
        e = tolower(targ[i])
        if (e == "") continue
        if (inmatch) {
          if (anyuser(e)) emit("ALLOW", matchloc, kw)
          if (substr(e, 1, 1) == "!") bn[depth, kw]++
          else bp[depth, kw]++
          continue
        }
        if (anyuser(e)) emit("ALLOW", loc, kw)
        if (substr(e, 1, 1) == "!") { negn[kw]++; if (negloc[kw] == "") negloc[kw] = loc }
        else plain[kw]++
      }
      continue
    }
    if (n != 1) { emit("PARSE", loc, kw); continue }
    w = weakcode(kw, (kw == "ciphers" || kw == "macs") ? targ[1] : tolower(targ[1]))
    if (w < 0) { emit("PARSE", loc, kw); continue }
    emit("JUDGED", loc, kw)
    if (!inmatch) { if (!(kw in gseen)) { gseen[kw] = 1; gw[kw] = w; gloc[kw] = loc } }
    else if (matchall) { if (!(kw in mseen)) { mseen[kw] = 1; mw[kw] = w; mloc[kw] = matchloc } }
    else if (w > 0) emit("MATCH", matchloc, kw)
  }
  if (rc < 0) emit("UNREAD", f, "")
  close(f)
  endblock(depth)
}
BEGIN { FS = "\t"; SQ = sprintf("%c", 39); TRAIL = "[ \t\r" sprintf("%c", 12) "]+$" }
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
    | LC_ALL=C sort; echo "@rc=${PIPESTATUS[0]}.${PIPESTATUS[1]}.${PIPESTATUS[2]}")"
  _rc="${_o##*@rc=}"
  [[ "$_rc" == "0.0.0" ]] || _fin_note_fail "$SRC"
  printf -v "$_var" '%s' "${_o%@rc=*}"
}
_p600_all=""
_p600_list _p600_all 'sshd_config' 'sshd_config.*' '*.conf'
_p600_main="$(printf '%s\n' "$_p600_all" | grep -E '(^|/)sshd_config(\.[^/]*)?$' | grep -vE '/sshd_config\.d/' || true)"
_p600_drop="$(printf '%s\n' "$_p600_all" | grep -E '/sshd_config\.d/[^/]*\.conf$' || true)"

if [[ -z "$_p600_main" && -z "$_p600_drop" ]]; then
  [[ -n "$_FIN_PARSE_BAD" ]] || record "SKIP" "P-600 SSH daemon baseline" "No sshd configuration found"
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
  done <<< "$(printf '%s\n' "$_p600_out" | grep -E "^(UNREAD|PARSE)${_p600_tab}" || true)"

  _p600_pick() { printf '%s\n' "$_p600_out" | grep "^$1${_p600_tab}" | cut -f2 | LC_ALL=C sort -u || true; }
  _p600_fail="$(_p600_pick FAILAUTH)"
  _p600_weak="$(_p600_pick WEAK)"
  _p600_match="$(_p600_pick MATCH)"
  _p600_allow="$(_p600_pick ALLOW)"
  _p600_kws="$(printf '%s\n' "$_p600_out" | grep "^MATCH${_p600_tab}" | cut -f3 | LC_ALL=C sort -u | tr '\n' ' ' | sed 's/ $//')"
  _p600_judged=$(printf '%s\n' "$_p600_out" | grep -c "^JUDGED${_p600_tab}" || true)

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
    if [[ "$_p600_judged" -gt 0 ]]; then
      record "PASS" "P-600 SSH daemon baseline" "$_p600_n sshd configuration file(s) read; no explicit weak effective setting (a missing key is not judged)"
    else
      record "SKIP" "P-600 SSH daemon baseline" "$_p600_n sshd configuration file(s) found, none sets an audited keyword or an allow-list"
    fi
  fi
fi

_fin_parse_report "P-600"
