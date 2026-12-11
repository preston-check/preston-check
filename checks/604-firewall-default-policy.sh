#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-604
name: Firewall Default Policy
description: Finds host firewall rulesets whose default is open. An nftables base chain on the input or forward hook with no policy (nftables treats an unset policy as accept) or an explicit policy accept; an input chain that exists only in an ip table (IPv6 stays open) or only in an ip6 table (IPv4 stays open) when no inet table covers it; a rule with no match expression that accepts, which makes the chain's policy irrelevant; iptables -P INPUT or FORWARD ACCEPT and an iptables-save :INPUT or :FORWARD ACCEPT in the filter table; ufw default allow incoming and DEFAULT_INPUT_POLICY ACCEPT; and a firewalld zone whose target is ACCEPT. A table flagged dormant hooks nothing and is not counted. A delete, flush or destroy after a table is defined makes the text unreliable (the rules shown are then not the rules in force) and is reported as not judgeable. Output chains are not judged (an allow-listed egress is a deployment decision) and a missing input chain is not reported (a ruleset may be split across files).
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
frameworks: CIS-v8:4.4, CIS-v8:12.2, PCI-DSS:4.0:1.3.1, PCI-DSS:4.0:1.4.1, NIST-CSF:2.0:PR.IR, ISO-27001:2022:8.20, ISO-27001:2022:8.22
cwe: 1188, 693
tags: security-rings,ring2-network
false_positive_rate: medium
performance_class: fast
origin: Reported by the Security Rings Cookbook (written 2026-12-10), chapter 4 recipe 2 (default-drop in three directions) and chapter 6 recipe 5 (the firewall's default policy), which cites the nftables wiki: with no policy selected the default policy accept is used. Re-checked here in a Debian container (nftables 1.1.3, CAP_NET_ADMIN): a chain loaded with no policy is listed as policy accept; flags dormant and the replace idiom (table X, delete table X, table X {...}) load; a delete table after a definition leaves an empty ruleset. Not independently reproduced: the cookbook's account of how a container runtime's published ports bypass an input-only ruleset.
PRESTON_META

echo "P-604: Firewall Default Policy"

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

# The default is what a ruleset does with traffic no rule names. An nftables base chain on the input or forward
# hook must say drop (an unset policy is accept), and both address families must be covered. The rules are read
# by one pass that keeps nested braces, so a set such as `ip saddr { a, b } tcp dport 22 accept` does not end a
# chain early and a quoted string holding a brace or a # is not syntax. Findings are KIND file:line pairs.
AWK_NFT='
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
function reset_file() {
  depth = 0; defined = 0; carry = ""; stcond = 0; np = 0; unreliable = 0; nbase = 0; ncmd = 0
}
function pend(k, loc) { P[++np] = k " " loc }
function hookof(s) {
  if (!match(s, /hook[ \t]+[a-z]+/)) return ""
  s = substr(s, RSTART, RLENGTH); sub(/^hook[ \t]+/, "", s); return s
}
function polof(s) {
  if (!match(s, /policy[ \t]+(accept|drop)/)) return ""
  s = substr(s, RSTART, RLENGTH); sub(/^policy[ \t]+/, "", s); return s
}
function isfam(s) { return (s ~ /^(ip|ip6|inet|arp|bridge|netdev)$/) }
function chain_done(   fam) {
  if (ch_hook != "input" && ch_hook != "forward") return
  nbase++
  if (ch_pol != "drop") pend("POLICY", FILENAME ":" ch_line)
  if (ch_unc > 0) pend("UNCOND", FILENAME ":" ch_unc)
  if (ch_hook == "input") pend("INCH", tb_fam " " (ch_pol == "" ? "none" : ch_pol) " " FILENAME ":" ch_line)
}
function table_done(   i) {
  if (!tb_dorm) for (i = 1; i <= np; i++) print P[i]
  np = 0; defined = 1
}
function strip_rule(s,   r, i) {
  r = s
  for (i = 0; i < 12; i++) {
    sub(/^[ \t]+/, "", r)
    if (r ~ /^counter([ \t]+(packets|bytes)[ \t]+[0-9]+)*([ \t]|$)/) sub(/^counter([ \t]+(packets|bytes)[ \t]+[0-9]+)*/, "", r)
    else if (r ~ /^log([ \t]|$)/) sub(/^log/, "", r)
    else if (r ~ /^(prefix|level|flags|group|snaplen|queue-threshold)[ \t]+[^ \t]+/) sub(/^(prefix|level|flags|group|snaplen|queue-threshold)[ \t]+[^ \t]+/, "", r)
    else if (r ~ /^comment[ \t]+[^ \t]+/) sub(/^comment[ \t]+[^ \t]+/, "", r)
    else break
  }
  return trim(r)
}
function stmt(buf,   s, r, h, p) {
  s = tolower(trim(buf))
  # A statement ends at a newline or a semicolon. When the parser is back at chain depth, an empty buffer is a
  # terminator too (the text after a closing set brace), so a match condition cannot leak into the next statement.
  if (s == "") { if (depth >= 1 && ctx[depth] == "chain") stcond = 0; return }
  if (depth == 0) {
    if (defined && s ~ /^(nft[ \t]+)?(delete|flush|destroy)[ \t]+/ && !unreliable) { unreliable = 1; print "UNRELIABLE " FILENAME ":" FNR }
    return
  }
  if (ctx[depth] == "table") { if (s ~ /^flags[ \t]+dormant/) tb_dorm = 1; return }
  if (ctx[depth] != "chain") return
  if (s ~ /^type[ \t]/) { h = hookof(s); if (h != "") ch_hook = h; return }
  if (s ~ /^policy[ \t]+/) { p = s; sub(/^policy[ \t]+/, "", p); sub(/[ \t].*$/, "", p); ch_pol = p; return }
  if (s ~ /^(flags|priority|comment|devices)[ \t]/) return
  r = strip_rule(s)
  if (r == "accept" && !stcond && ch_unc == 0) ch_unc = FNR
  stcond = 0
}
function open_ctx(buf,   h, w, n) {
  h = trim(buf)
  if (h == "") h = carry
  carry = ""
  if (depth == 0) {
    sub(/^(add|create)[ \t]+/, "", h)
    if (h !~ /^table[ \t]+[A-Za-z0-9_.-]+([ \t]+[A-Za-z0-9_.-]+)?$/) return
    n = split(h, w, /[ \t]+/)
    tb_fam = "ip"
    if (n >= 3 && isfam(w[2])) tb_fam = w[2]
    tb_dorm = 0; tb_line = FNR; np = 0
    depth = 1; ctx[1] = "table"
    return
  }
  if (ctx[depth] == "table" && h ~ /^chain[ \t]+[A-Za-z0-9_.-]+$/) {
    depth++; ctx[depth] = "chain"; ch_hook = ""; ch_pol = ""; ch_line = FNR; ch_unc = 0; stcond = 0
    return
  }
  if (ctx[depth] == "chain") stcond = 1
  depth++; ctx[depth] = "other"
}
function close_ctx() {
  if (depth == 0) return
  if (ctx[depth] == "chain") chain_done()
  depth--
  if (depth == 0) table_done()
}
# The command forms: nft add chain [family] table name { type ...; policy ...; } and nft add rule [family] table
# chain <rule>, with or without sudo, a path to nft and flags, with the body single- or double-quoted or with its
# braces and semicolons backslash-escaped. Quoting and escapes are removed (never blanked) so that what the shell
# would hand to nft is what is read. An omitted family is ip. A chain written this way is judged when the file ends,
# so a rule added later can still be attached to it. A name that is a shell variable cannot be read and is left out.
function cmd_line(raw,   c, w, n, k, fam, tb, nm, m, rest, i, j, rt) {
  c = raw; gsub(/\\/, "", c); gsub(/[\047"]/, " ", c); sub(/[ \t]*#.*$/, "", c)
  if (match(c, /(^|[^A-Za-z0-9_])chain[ \t]+((ip6|ip|inet|arp|bridge|netdev)[ \t]+)?[A-Za-z0-9_.-]+[ \t]+[A-Za-z0-9_.-]+[ \t]*[{]/)) {
    m = substr(c, RSTART + RLENGTH); rest = substr(c, RSTART, RLENGTH)
    sub(/[ \t]*[{]$/, "", rest); sub(/^[^c]*chain[ \t]+/, "", rest)
    n = split(rest, w, /[ \t]+/)
    if (isfam(w[1])) { fam = w[1]; tb = w[2]; nm = w[3] } else { fam = "ip"; tb = w[1]; nm = w[2] }
    k = fam SUBSEP tb SUBSEP nm
    if (!(k in ckl)) cord[++ncmd] = k
    m = tolower(m); ckh[k] = hookof(m); ckp[k] = polof(m); ckl[k] = FNR; ckf[k] = fam
    return 1
  }
  if (match(c, /(^|[^A-Za-z0-9_])(add|insert)[ \t]+rule[ \t]+[^ \t]/)) {
    rest = substr(c, RSTART + RLENGTH - 1)
    n = split(rest, w, /[ \t]+/)
    i = 1; fam = "ip"
    if (isfam(w[1])) { fam = w[1]; i = 2 }
    tb = w[i]; nm = w[i + 1]
    rt = rest
    for (j = 1; j <= i + 1; j++) sub(/^[ \t]*[^ \t]+/, "", rt)
    if (tb != "" && nm != "" && strip_rule(tolower(rt)) == "accept") {
      k = fam SUBSEP tb SUBSEP nm
      if (!(k in rul)) rul[k] = FNR
    }
    return 1
  }
  return 0
}
function flush_cmd(   i, k, kk) {
  for (i = 1; i <= ncmd; i++) {
    k = cord[i]
    ch_hook = ckh[k]; ch_pol = ckp[k]; ch_line = ckl[k]; tb_fam = ckf[k]
    ch_unc = (k in rul) ? rul[k] : 0
    chain_done()
  }
  for (i = 1; i <= np; i++) print P[i]
  np = 0; ncmd = 0
  for (kk in ckh) delete ckh[kk]
  for (kk in ckp) delete ckp[kk]
  for (kk in ckl) delete ckl[kk]
  for (kk in ckf) delete ckf[kk]
  for (kk in rul) delete rul[kk]
  for (kk in cord) delete cord[kk]
}
function file_end() {
  if (depth > 0) print "BAD " pf ":" tb_line
  flush_cmd()
  if (nbase == 0) print "NOCHAIN " pf ":1"
}
FNR == 1 { if (inf) file_end(); reset_file(); inf = 1; pf = FILENAME }
{
  line = $0; sub(/\r$/, "", line)
  if (depth == 0 && cmd_line(line)) next
  t = line; gsub(/"[^"]*"/, "\"\"", t); sub(/[ \t]*#.*$/, "", t)
  n = length(t); buf = ""
  for (i = 1; i <= n; i++) {
    c = substr(t, i, 1)
    if (c == "{") { open_ctx(buf); buf = "" }
    else if (c == "}") { stmt(buf); buf = ""; carry = ""; close_ctx() }
    else if (c == ";") { stmt(buf); buf = ""; carry = "" }
    else buf = buf c
  }
  stmt(buf)
  if (trim(buf) != "") carry = trim(buf)
}
END { if (inf) file_end() }
'

# iptables, ufw and firewalld defaults. iptables-save keeps each chain default on a :CHAIN POLICY line inside a
# *table section, and only the filter table's INPUT and FORWARD matter (mangle and raw chains accept by design).
# A firewalld zone named trusted accepts by definition. Findings are LEGACY file:line pairs.
AWK_FWL='
FNR == 1 { tbl = "" }
{
  line = $0; sub(/\r$/, "", line)
  if (line ~ /^[ \t]*(#|\/\/)/) next
  if (line ~ /^\*[a-z]+/) { tbl = line; sub(/^\*/, "", tbl); sub(/[^a-z].*$/, "", tbl); next }
  if (line ~ /^COMMIT/) { tbl = ""; next }
  if (tbl == "filter" && line ~ /^:(INPUT|FORWARD)[ \t]+ACCEPT/) { print "LEGACY " FILENAME ":" FNR; next }
  if (line ~ /(^|[^A-Za-z0-9_])ip6?tables/ && line ~ /(-P|--policy)[ \t]+(INPUT|FORWARD)[ \t]+ACCEPT/) { print "LEGACY " FILENAME ":" FNR; next }
  if (line ~ /^[ \t]*DEFAULT_(INPUT|FORWARD)_POLICY[ \t]*=[ \t]*["\047]?ACCEPT/) { print "LEGACY " FILENAME ":" FNR; next }
  if (line ~ /(^|[^A-Za-z0-9_])ufw[ \t]+default[ \t]+allow[ \t]+(incoming|routed|forward)/) { print "LEGACY " FILENAME ":" FNR; next }
  if (line ~ /<zone[ \t][^>]*target=["\047](%%)?ACCEPT(%%)?["\047]/ && FILENAME !~ /(^|\/)trusted[^\/]*\.xml$/) print "LEGACY " FILENAME ":" FNR
}
'

NFT_SEL='hook[[:space:]]+(input|forward)'
LEG_SEL='ip6?tables|DEFAULT_(INPUT|FORWARD)_POLICY|ufw[[:space:]]+default|<zone[[:space:]]|^:(INPUT|FORWARD)[[:space:]]+ACCEPT'

nft_files="$(_pq_files -i "$NFT_SEL" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" --include='*.nft' --include='*.nftables' --include='*.rules' --include='nftables.conf')"
leg_files="$(_pq_files "$LEG_SEL" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" --include='*.xml' --include='ufw' --include='*.rules' --include='rules.v4' --include='rules.v6' --include='iptables*')"

if [[ -z "$nft_files" && -z "$leg_files" ]]; then
  record "SKIP" "P-604 Firewall default policy" "No nftables, iptables, ufw or firewalld configuration found"
else
  if [[ -n "$nft_files" ]]; then
    nft_out=""; _fin_awk nft_out "$nft_files" "$AWK_NFT"
    while IFS= read -r _bad; do
      [[ -n "$_bad" ]] && _fin_note_fail "${_bad%:*}"
    done <<< "$(printf '%s\n' "$nft_out" | sed -n 's/^BAD //p')"
    while IFS= read -r _bad; do
      [[ -n "$_bad" ]] && _fin_note_fail "${_bad%:*}"
    done <<< "$(printf '%s\n' "$nft_out" | sed -n 's/^NOCHAIN //p')"
    nft_pol="$(printf '%s\n' "$nft_out" | sed -n 's/^POLICY //p')"
    nft_unc="$(printf '%s\n' "$nft_out" | sed -n 's/^UNCOND //p')"
    nft_unr="$(printf '%s\n' "$nft_out" | sed -n 's/^UNRELIABLE //p')"
    nft_inch="$(printf '%s\n' "$nft_out" | sed -n 's/^INCH //p')"
    # Coverage is judged over every file scanned, because a ruleset is often split into one file per family.
    _v4=0; _v6=0; _v4locs=""; _v6locs=""
    while read -r _fam _pol _loc; do
      [[ -n "$_loc" && "$_pol" == "drop" ]] || continue
      case "$_fam" in
        inet) _v4=1; _v6=1 ;;
        ip)   _v4=1; _v4locs="$_v4locs$_loc"$'\n' ;;
        ip6)  _v6=1; _v6locs="$_v6locs$_loc"$'\n' ;;
      esac
    done <<< "$nft_inch"
    nft_cov=""
    [[ "$_v4" -eq 1 && "$_v6" -eq 0 ]] && nft_cov="$_v4locs"
    [[ "$_v6" -eq 1 && "$_v4" -eq 0 ]] && nft_cov="$_v6locs"
    nft_cov="$(printf '%s' "$nft_cov" | sed '/^$/d')"
    if [[ -n "$nft_pol" ]]; then
      cnt=$(printf '%s\n' "$nft_pol" | wc -l | tr -d ' ')
      record "WARN" "P-604 Base chain default policy" "$cnt base chain(s) on the input or forward hook have no policy or policy accept: nftables treats an unset policy as accept, so traffic no rule names is let through. Say policy drop and add named exceptions" "$(printf '%s\n' "$nft_pol" | _pq_show)"
    fi
    if [[ -n "$nft_cov" ]]; then
      cnt=$(printf '%s\n' "$nft_cov" | wc -l | tr -d ' ')
      record "WARN" "P-604 Address-family coverage" "$cnt input chain(s) with policy drop sit in an ip or ip6 table and no table covers the other address family: that family's traffic is not filtered. Use an inet table, or add the matching ip6 or ip table" "$(printf '%s\n' "$nft_cov" | _pq_show)"
    fi
    if [[ -n "$nft_unc" ]]; then
      cnt=$(printf '%s\n' "$nft_unc" | wc -l | tr -d ' ')
      record "WARN" "P-604 Unconditional accept" "$cnt rule(s) in an input or forward base chain accept with no match expression (accept, counter accept, a logged accept): the chain's drop policy is never reached" "$(printf '%s\n' "$nft_unc" | _pq_show)"
    fi
    if [[ -n "$nft_unr" ]]; then
      cnt=$(printf '%s\n' "$nft_unr" | wc -l | tr -d ' ')
      record "WARN" "P-604 Ruleset not judgeable" "$cnt file(s) delete, flush or destroy something after a table is defined: the rules shown are then not the rules in force, so the policy above cannot be trusted. A flush ruleset before the tables, or the table X / delete table X / table X { } replace idiom, is fine" "$(printf '%s\n' "$nft_unr" | _pq_show)"
    fi
    if [[ -z "$nft_pol" && -z "$nft_cov" && -z "$nft_unc" && -z "$nft_unr" && "$_FIN_SITE_OK" -eq 1 ]]; then
      record "PASS" "P-604 nftables base chains" "Every input and forward base chain says policy drop, both address families are covered and no unconditional accept defeats the policy"
    fi
  fi
  if [[ -n "$leg_files" ]]; then
    leg_out=""; _fin_awk leg_out "$leg_files" "$AWK_FWL"
    leg_hits="$(printf '%s\n' "$leg_out" | sed -n 's/^LEGACY //p')"
    if [[ -n "$leg_hits" ]]; then
      cnt=$(printf '%s\n' "$leg_hits" | wc -l | tr -d ' ')
      record "WARN" "P-604 Legacy firewall defaults" "$cnt setting(s) leave the default open: iptables -P INPUT or FORWARD ACCEPT, :INPUT or :FORWARD ACCEPT in the filter table, ufw default allow incoming, DEFAULT_INPUT_POLICY ACCEPT, or a firewalld zone with target ACCEPT" "$(printf '%s\n' "$leg_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
      record "PASS" "P-604 Legacy firewall defaults" "No iptables, ufw or firewalld default is open"
    fi
  fi
fi

_fin_parse_report "P-604"
