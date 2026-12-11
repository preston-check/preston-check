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

# Stated limits. A line scanner cannot judge these, so the file is reported as not judged (Parser coverage, never a PASS)
# and no parsing is added for them: a chain or rule command that holds a shell expansion with a # in it (${VAR#x}, ${#x},
# $#), a variable standing for a name, a multi-line `add chain ... {` body, a line over 4096 characters, a here-document
# or an XML comment still open at the end of its file, and anything a shell builds at run time. A here-document is nft
# text only when nft reads it: -f or --file (alone or in a cluster such as -nf) naming stdin, /dev/stdin, /dev/fd/0 or
# /proc/self/fd/0, or a plain writer (cat or tee, optionally under sudo) putting it in a *.nft, *.nftables, *.rules or
# nftables.conf file. Only the pipeline that holds the << decides that; a file named by a later command says nothing.
# Any other here-document is shell text, and a quote or backslash touching a policy or verdict value in it (a shell reads
# policy "drop" as a drop, nft refuses it) makes the file not judged. When the here-document word is not quoted the shell
# expands the body first, so a ${VAR#x} or $# in a chain statement, or a variable as the policy, also makes it not judged.
# # is a comment in shell and rules files, <!-- --> only in .xml files, and a backslash escapes inside "..." and outside
# quotes. Not run against a real shell: the quote and escape rules follow POSIX shell quoting.

# The default is what a ruleset does with traffic no rule names. An nftables base chain on the input or forward
# hook must say drop (an unset policy is accept), and both address families must be covered. The rules are read
# by one pass that keeps nested braces, so a set such as `ip saddr { a, b } tcp dport 22 accept` does not end a
# chain early and a quoted string holding a brace or a # is not syntax. nftables is case-sensitive and takes a keyword or
# a value exactly as written, so a ruleset that spells one differently (policy DROP, "drop", 1, hook INPUT) is not
# the ruleset it appears to be. Findings are KIND file:line pairs.
AWK_NFT='
BEGIN { split("", SEG); split("", BST) }
function bad_here() { print "BAD " pf ":" FNR }
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
function reset_file() {
  depth = 0; defined = 0; carry = ""; stcond = 0; np = 0; unreliable = 0; nbase = 0; ndorm = 0; ncmd = 0
  nbc = 0; ncand = 0; njudged = 0; cfirst = 0
}
function pend(k, loc) { P[++np] = k " " loc }
function hookof(s) {
  if (!match(s, /hook[ \t]+[a-z]+/)) return ""
  s = substr(s, RSTART, RLENGTH); sub(/^hook[ \t]+/, "", s); return s
}
function isfam(s) { return (s ~ /^(ip|ip6|inet|arp|bridge|netdev)$/) }
# A chain is one thing however often it is named: the block form, the add chain command and a later chain command
# that only changes the policy are merged under (family, table, chain), a later mention overriding only what it states.
# A policy that is stated but not literally accept or drop is stated as "invalid", never left out: leaving it out would
# let an earlier drop stand over a command nft rejects.
function merge_chain(k, fam, h, p, ln, unc) {
  if (!(k in ckl)) { cord[++ncmd] = k; ckl[k] = ln; ckf[k] = fam; ckh[k] = ""; ckp[k] = "" }
  if (h != "") ckh[k] = h
  if (p != "") ckp[k] = p
  if (h != "" || p != "") ckl[k] = ln
  if (unc > 0 && !(k in rul)) rul[k] = unc
}
function judge_chain(k,   h, p) {
  h = ckh[k]; p = ckp[k]
  if (h != "input" && h != "forward") return
  nbase++
  if (p != "drop") pend("POLICY", pf ":" ckl[k])
  if ((k in rul) && rul[k] > 0) pend("UNCOND", pf ":" rul[k])
  if (h == "input") pend("INCH", ckf[k] " " (p == "" ? "none" : p) " " pf ":" ckl[k])
}
function blk_chain() {
  nbc++; bk[nbc] = tb_fam SUBSEP tb_name SUBSEP ch_name
  bf[nbc] = tb_fam; bh[nbc] = ch_hook; bp[nbc] = ch_pol; bl[nbc] = ch_line; bu[nbc] = ch_unc
}
function table_done(   i) {
  for (i = 1; i <= nbc; i++) {
    if (tb_dorm) { dk[bk[i]] = 1; if (bh[i] == "input" || bh[i] == "forward") ndorm++ }
    else merge_chain(bk[i], bf[i], bh[i], bp[i], bl[i], bu[i])
  }
  nbc = 0; defined = 1
}
function dec(r, tail,   i) {
  for (i = 0; i < 12; i++) {
    sub(/^[ \t]+/, "", r)
    if (tail && r ~ /^comment([ \t]|$)/) { r = ""; break }
    if (r ~ /^counter[ \t]+name[ \t]+[^ \t]+/) sub(/^counter[ \t]+name[ \t]+[^ \t]+/, "", r)
    else if (r ~ /^counter([ \t]+(packets|bytes)[ \t]+[0-9]+)*([ \t]|$)/) sub(/^counter([ \t]+(packets|bytes)[ \t]+[0-9]+)*/, "", r)
    else if (r ~ /^notrack([ \t]|$)/) sub(/^notrack/, "", r)
    else if (r ~ /^(meta|ct)[ \t]+(mark|nftrace|label|zone|priority)[ \t]+set[ \t]+[^ \t]+/) sub(/^(meta|ct)[ \t]+(mark|nftrace|label|zone|priority)[ \t]+set[ \t]+[^ \t]+/, "", r)
    else if (r ~ /^log([ \t]|$)/) sub(/^log/, "", r)
    else if (r ~ /^(prefix|level|flags|group|snaplen|queue-threshold)[ \t]+[^ \t]+/) sub(/^(prefix|level|flags|group|snaplen|queue-threshold)[ \t]+[^ \t]+/, "", r)
    else if (r ~ /^comment[ \t]+[^ \t]+/) sub(/^comment[ \t]+[^ \t]+/, "", r)
    else break
  }
  return r
}
# A rule is a bare accept when nothing but decorations (counter, log, comment, notrack, a mark set) stands before or after the verdict.
function strip_rule(s,   r, rest) {
  r = trim(dec(s, 0))
  if (r ~ /^accept([ \t]|$)/) {
    rest = trim(dec(substr(r, 7), 1))
    if (rest == "") r = "accept"
  }
  return r
}
# The two fields of a chain body that are judged, read exactly as nft reads them. A keyword (type, hook, policy) or a
# hook name spelled in any other case makes the file not judgeable; a policy that is not literally accept
# or drop, or is stated twice (nft refuses "you cannot set chain policy twice"), is stored as invalid so the chain is
# flagged; a second type statement leaves it unstated which hook applies. Returns 1 when the statement was one of these.
function chain_field(so, s,   h, v) {
  if (s ~ /^type([ \t]|$)/) {
    if (so !~ /^type[ \t]/ || (s ~ /(^|[ \t])hook[ \t]/ && so !~ /(^|[ \t])hook[ \t]+[a-z]+([ \t]|$)/)) { bad_here(); return 1 }
    if (++ch_ntype > 1) bad_here()
    h = hookof(s)
    if (h != "") { ch_hook = h; if (h == "input" || h == "forward") njudged++ }
    return 1
  }
  if (s ~ /^policy([ \t]|$)/) {
    if (so !~ /^policy([ \t]|$)/) { bad_here(); return 1 }
    if (++ch_npol > 1) { ch_pol = "invalid"; return 1 }
    if (so ~ /^policy[ \t]+(accept|drop)$/) { v = so; sub(/^policy[ \t]+/, "", v); ch_pol = v } else ch_pol = "invalid"
    return 1
  }
  return 0
}
function stmt(buf,   s, r) {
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
  if (chain_field(trim(buf), s)) return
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
    tb_name = w[n]
    tb_dorm = 0; tb_line = FNR; nbc = 0
    depth = 1; ctx[1] = "table"
    return
  }
  if (ctx[depth] == "table" && h ~ /^chain[ \t]+[A-Za-z0-9_.-]+$/) {
    n = split(h, w, /[ \t]+/); ch_name = w[2]
    depth++; ctx[depth] = "chain"; ch_hook = ""; ch_pol = ""; ch_ntype = 0; ch_npol = 0; ch_line = FNR; ch_unc = 0; stcond = 0
    return
  }
  if (ctx[depth] == "chain") stcond = 1
  depth++; ctx[depth] = "other"
}
function close_ctx() {
  if (depth == 0) return
  if (ctx[depth] == "chain") blk_chain()
  depth--
  if (depth == 0) table_done()
}
# A line holds several shell commands. It is cut at ; && || | & and at a redirection, outside quotes, backslash
# escapes and braces (the body of a chain is braced, and an nft script puts its own semicolons inside it). A line over
# the length cap is not cut at all (-1): reading only part of it would judge the part and miss the rest.
function split_cmds(raw,   n, i, ch, q, bd, esc, cur, len) {
  len = length(raw)
  if (len > 4096) return -1
  n = 0; q = ""; bd = 0; esc = 0; cur = ""
  for (i = 1; i <= len; i++) {
    ch = substr(raw, i, 1)
    if (esc) { cur = cur ch; esc = 0; continue }
    if (ch == "\\") { cur = cur ch; esc = 1; continue }
    if (q != "") { cur = cur ch; if (ch == q) q = ""; continue }
    if (ch == "\047" || ch == "\"") { q = ch; cur = cur ch; continue }
    if (ch == "#" && (cur == "" || cur ~ /[ \t]$/)) break
    if (ch == "{") bd++
    else if (ch == "}") { if (bd > 0) bd-- }
    else if (bd == 0 && (ch == ";" || ch == "|" || ch == "&" || ch == ">" || ch == "<")) {
      if ((ch == ">" || ch == "<") && cur ~ /[ \t][0-9]$/) sub(/[0-9]$/, "", cur)
      CM[++n] = cur; cur = ""; continue
    }
    cur = cur ch
  }
  CM[++n] = cur
  return n
}
# What the shell hands to nft: quotes and backslash escapes removed the way a shell removes them, so a quote that is
# inside the other kind of quote stays, and reaches nft as the string quote it is (nft then rejects policy "drop").
function unshell(s,   i, n, ch, q, out, nx) {
  n = length(s); q = ""; out = ""
  for (i = 1; i <= n; i++) {
    ch = substr(s, i, 1)
    if (q == "\047") { if (ch == q) q = ""; else out = out ch; continue }
    if (q == "\"") {
      if (ch == "\"") { q = ""; continue }
      if (ch == "\\") {
        nx = substr(s, i + 1, 1)
        if (nx == "\"" || nx == "\\" || nx == "$" || nx == "`") { out = out nx; i++; continue }
      }
      out = out ch; continue
    }
    if (ch == "\047" || ch == "\"") { q = ch; continue }
    if (ch == "\\") { out = out substr(s, i + 1, 1); i++; continue }
    out = out ch
  }
  return out
}
# nft reads commands separated by a semicolon or a newline, with braces for a body and "..." for a string; a # outside a
# string ends the line, wherever it stands in the word. Fills A[1..n] with the commands and returns n.
function nft_split(c, A,   n, i, len, ch, q, bd, cur) {
  n = 0; q = 0; bd = 0; cur = ""; len = length(c)
  for (i = 1; i <= len; i++) {
    ch = substr(c, i, 1)
    if (q) { cur = cur ch; if (ch == "\"") q = 0; continue }
    if (ch == "\"") { q = 1; cur = cur ch; continue }
    if (ch == "#") break
    if (ch == "{") bd++
    else if (ch == "}") { if (bd > 0) bd-- }
    else if (ch == ";" && bd == 0) { A[++n] = cur; cur = ""; continue }
    cur = cur ch
  }
  A[++n] = cur
  return n
}
# The position of the brace that closes a body whose opening brace has just been read, or 0 when the text ends first.
function body_end(s,   i, len, ch, q, d) {
  len = length(s); q = 0; d = 1
  for (i = 1; i <= len; i++) {
    ch = substr(s, i, 1)
    if (q) { if (ch == "\"") q = 0; continue }
    if (ch == "\"") { q = 1; continue }
    if (ch == "{") d++
    else if (ch == "}") { d--; if (d == 0) return i }
  }
  return 0
}
# Every statement of the body is judged the way the block form judges it: type and policy are fields of the chain, flags,
# priority, comment and devices are not rules, and anything else is a rule, of which a bare accept (nothing but
# decorations around the verdict) makes the policy of the chain unreachable. ch_unc is the line of the first such rule.
function chain_body(body,   n, i, so, s) {
  n = nft_split(body, BST)
  for (i = 1; i <= n; i++) {
    so = trim(BST[i]); if (so == "") continue
    s = tolower(so)
    if (chain_field(so, s)) continue
    if (s ~ /^(flags|priority|comment|devices)[ \t]/) continue
    if (strip_rule(s) == "accept" && ch_unc == 0) ch_unc = FNR
  }
}
# The command forms: nft add chain [family] table name { type ...; policy ...; }, nft chain [family] table name
# { policy ...; } and nft add|insert|replace rule [family] table chain [position|index|handle N] <rule>, with or
# without sudo, a path to nft and flags, with the body single- or double-quoted or with its braces and semicolons
# backslash-escaped. One argument can hold several commands (a quoted add chain, then a semicolon, then add rule), so what the shell hands
# to nft is cut at semicolons and every command is read. Text that follows a chain body inside its command, or a body
# that is not closed on the line, is not judgeable. An omitted family is ip. A chain written this way is judged when
# the file ends, so a rule added later can still be attached to it. A name that is a shell variable cannot be read and
# is left out.
function cmd_seg(c,   w, n, k, fam, tb, nm, rest, i, j, rt, hd, tl, e) {
  if (match(c, /(^|[^A-Za-z0-9_])chain[ \t]+((ip6|ip|inet|arp|bridge|netdev)[ \t]+)?[A-Za-z0-9_.-]+[ \t]+[A-Za-z0-9_.-]+[ \t]*[{]/)) {
    hd = substr(c, RSTART + RLENGTH); rest = substr(c, RSTART, RLENGTH)
    sub(/[ \t]*[{]$/, "", rest); sub(/^[^c]*chain[ \t]+/, "", rest)
    n = split(rest, w, /[ \t]+/)
    if (isfam(w[1])) { fam = w[1]; tb = w[2]; nm = w[3] } else { fam = "ip"; tb = w[1]; nm = w[2] }
    k = fam SUBSEP tb SUBSEP nm
    e = body_end(hd)
    # A body that is not closed on this line continues on the next ones, which are not read as part of it: whatever it
    # holds (a policy, a type, a rule) is unseen, so the file is not judgeable. That holds for an empty head too.
    if (e == 0) bad_here()
    else { tl = trim(substr(hd, e + 1)); hd = substr(hd, 1, e - 1); if (tl != "") bad_here() }
    ch_hook = ""; ch_pol = ""; ch_ntype = 0; ch_npol = 0; ch_unc = 0
    chain_body(hd)
    merge_chain(k, fam, ch_hook, ch_pol, FNR, ch_unc)
    return 1
  }
  if (match(c, /(^|[^A-Za-z0-9_])(add|insert|replace)[ \t]+rule[ \t]+[^ \t]/)) {
    rest = substr(c, RSTART + RLENGTH - 1)
    n = split(rest, w, /[ \t]+/)
    i = 1; fam = "ip"
    if (isfam(w[1])) { fam = w[1]; i = 2 }
    tb = w[i]; nm = w[i + 1]
    rt = rest
    for (j = 1; j <= i + 1; j++) sub(/^[ \t]*[^ \t]+/, "", rt)
    rt = tolower(rt)
    for (j = 0; j < 2; j++) sub(/^[ \t]*(position|index|handle)[ \t]+[0-9]+/, "", rt)
    if (tb != "" && nm != "" && strip_rule(rt) == "accept") {
      k = fam SUBSEP tb SUBSEP nm
      if (!(k in rul)) rul[k] = FNR
    }
    return 1
  }
  return 0
}
# Quotes mean something different to the two readers: a shell removes them before nft sees the text, but in an nft
# script (a file nft reads, or the body of a here-document handed to it) a quote is nft syntax, so policy "drop" is the
# string "drop", which nft refuses. Text nft reads as written is passed on unchanged (innft).
function cmd_one(c,   n, i, got, used) {
  # A # inside a parameter expansion (${VAR#x}, ${#x}, $#) is not a comment, and the shell rewrites the word, so what nft
  # is handed is not what is written: a chain or rule command that holds one is not judgeable.
  if ((!innft || (hdw != "" && !hdq)) && c ~ /\$\{[^}]*#|\$#/ && tolower(c) ~ /(^|[^a-z0-9_])(chain|rule)([^a-z0-9_]|$)/) { bad_here(); return 1 }
  n = nft_split(innft ? c : unshell(c), SEG); got = 0
  for (i = 1; i <= n; i++) { used[i] = cmd_seg(SEG[i]); if (used[i]) got = 1 }
  # A command that is neither a chain nor a rule (a flush or a delete) is still read for what it does to the ruleset.
  if (got) for (i = 1; i <= n; i++) if (!used[i]) stmt(SEG[i])
  return got
}
function flush_cmd(   i, k, kk) {
  for (i = 1; i <= ncmd; i++) {
    k = cord[i]
    if (ckh[k] == "" && ckp[k] != "") print "BAD " pf ":" ckl[k]
    judge_chain(k)
  }
  for (k in rul) if (!(k in ckl) && !(k in dk)) print "BAD " pf ":" rul[k]
  for (i = 1; i <= np; i++) print P[i]
  np = 0; ncmd = 0
  for (kk in ckh) delete ckh[kk]
  for (kk in ckp) delete ckp[kk]
  for (kk in ckl) delete ckl[kk]
  for (kk in ckf) delete ckf[kk]
  for (kk in rul) delete rul[kk]
  for (kk in dk) delete dk[kk]
  for (kk in cord) delete cord[kk]
}
# More hook input or hook forward mentions outside comments than chains read means something here was not judged,
# whatever else was: the file is not judgeable.
function file_end() {
  if (hdw != "" || nhd != "") print "BAD " pf ":" hdline
  if (depth > 0) print "BAD " pf ":" tb_line
  flush_cmd()
  if (nbase + ndorm == 0) print "NOCHAIN " pf ":1"
  if (ncand > njudged) print "UNJUDGED " pf ":" cfirst
}
FNR == 1 {
  if (inf) file_end(); reset_file(); inf = 1; pf = FILENAME; json = (FILENAME ~ /\.json$/)
  nfile = (FILENAME ~ /\.(nft|nftables|rules)$/ || FILENAME ~ /(^|\/)nftables\.conf$/ || $0 ~ /^#!.*nft/)
  hdw = ""; nhd = ""; hdn = 0; nhn = 0; hdq = 0; nhq = 0; hdline = 0
}
{
  line = $0; sub(/\r$/, "", line)
  # A here-document in a shell script holds nft text, which is read as written. The word that ends it is read from the
  # line that opens it, and takes effect from the next line.
  if (nhd != "") { hdw = nhd; hdn = nhn; hdq = nhq; nhd = "" }
  if (hdw != "") {
    chk = line; if (hdtab) sub(/^\t+/, "", chk)
    if (chk == hdw) { hdw = ""; next }
  } else if (!nfile && line !~ /^[ \t]*#/ && match(line, /<<-?[ \t]*["\047\\]?[A-Za-z_][A-Za-z0-9_]*/) && !(RSTART > 1 && substr(line, RSTART - 1, 1) == "<")) {
    hs = RSTART; hl = RLENGTH
    nhd = substr(line, hs, hl); hdtab = (nhd ~ /^<<-/); nhq = (nhd ~ /^<<-?[ \t]*["\047\\]/); sub(/^<<-?[ \t]*["\047\\]?/, "", nhd)
    # Only the pipeline that owns the << decides who reads the body: the text before it back to the last ; && or ||, and
    # after it up to the next one. A file named by a later, unrelated command says nothing about this here-document.
    hpre = substr(line, 1, hs - 1); hpost = substr(line, hs + hl)
    sub(/^.*(;|&&|\|\|)/, "", hpre); sub(/(;|&&|\|\|).*$/, "", hpost)
    hseg = hpre " " hpost
    # nft text only when nft reads it: -f/--file (alone or in a cluster such as -nf) naming stdin or its fd paths, or a plain
    # writer (cat or tee) putting the body in a file nft reads (*.nft, *.nftables, *.rules, nftables.conf). For any other
    # consumer (bash, a script, a heredoc into some other command) the body is shell text and loses its quotes.
    nhn = (tolower(hseg) ~ /(^|[^a-z0-9_])nft([ \t]|$)/ && hseg ~ /(^|[ \t])(-[A-Za-z]*f|--file)[ \t=]*(-|\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0)([ \t;|&<>]|$)/)
    if (!nhn) nhn = (hseg ~ /^[ \t]*(sudo[ \t]+)?(cat|tee)([ \t]|$)/ && hseg ~ /(>>?[ \t]*|(^|[^A-Za-z0-9_])tee[ \t]+(-a[ \t]+)?)["\047]?[^ \t"\047;|&<>]*(\.nft|\.nftables|\.rules|nftables\.conf)["\047]?([ \t;|&<>]|$)/)
    hdline = FNR
  }
  innft = (nfile || (hdw != "" && hdn))
  # Another consumer reads the body as shell, nft as nft text, and the two disagree about quotes: a quote or backslash
  # touching a policy or verdict value (policy "drop" is a drop to a shell and an error to nft) cannot be judged either
  # way, so the file is not judgeable. Quotes around the braces of an nft command line are read the same by both.
  if (hdw != "" && !hdn && tolower(line) ~ /policy[ \t]*["\047\\]|["\047\\](accept|drop|reject)|(accept|drop|reject)["\047\\]/) bad_here()
  # The shell expands the body of a here-document whose word is not quoted before nft reads it, so a variable as the policy value is unknown.
  if (hdw != "" && hdn && !hdq && tolower(line) ~ /policy[ \t]*["\047]?[$`]/) bad_here()
  u = tolower(line)
  if (u ~ /^[ \t]*#/) u = ""
  else if (u !~ /["\047].*#/) sub(/[ \t]#.*$/, "", u)
  nh = gsub(/hook["\047]?([ \t]+|[ \t]*:[ \t]*)["\047]?(input|forward)/, "&", u)
  if (nh > 0) { ncand += nh; if (!cfirst) cfirst = FNR }
  if (json) next
  if (depth == 0) {
    nc = split_cmds(line); got = 0
    if (nc < 0 && u ~ /(^|[^a-z0-9_])(nft|add|create|insert|replace)([^a-z0-9_]|$)/ && u ~ /(^|[^a-z0-9_])(chain|rule)([^a-z0-9_]|$)/) bad_here()
    for (ci = 1; ci <= nc; ci++) { cons[ci] = 0; if (trim(CM[ci]) != "" && cmd_one(CM[ci])) { cons[ci] = 1; got = 1 } }
    if (got) { for (ci = 1; ci <= nc; ci++) if (!cons[ci]) stmt(CM[ci]); next }
  }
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
# A comment is not a setting: a # at the start of a word, outside quotes, ends the line, and an XML comment (one line or
# several) is not a zone.
function cut_hash(s,   i, n, ch, q) {
  n = length(s); q = ""
  if (n > 4096) return s
  for (i = 1; i <= n; i++) {
    ch = substr(s, i, 1)
    if (q == "\047") { if (ch == q) q = ""; continue }
    if (q == "\"") { if (ch == "\\") i++; else if (ch == q) q = ""; continue }
    if (ch == "\\") { i++; continue }
    if (ch == "\"" || ch == "\047") q = ch
    else if (ch == "#" && (i == 1 || substr(s, i - 1, 1) ~ /[ \t]/)) return substr(s, 1, i - 1)
  }
  return s
}
# An XML comment ends where --> is, however long the line: closing an open one costs one index() call, so a line over
# the cap can still end it. Walking a line over the cap for a new <!-- is what the cap forbids, and the caller reports it.
function cut_xml(s,   e) {
  if (xcm) { e = index(s, "-->"); if (e == 0) return ""; s = substr(s, e + 3); xcm = 0 }
  if (length(s) > 4096) return s
  while (match(s, /<!--/)) {
    e = index(substr(s, RSTART + 4), "-->")
    if (e == 0) { xcm = 1; xopen = FNR; return substr(s, 1, RSTART - 1) }
    s = substr(s, 1, RSTART - 1) " " substr(s, RSTART + 4 + e + 2)
  }
  return s
}
FNR == 1 {
  if (xcm) print "UNJUDGED " pf ":" xopen
  tbl = ""; xcm = 0; pf = FILENAME; xml = (FILENAME ~ /\.xml$/)
}
END { if (xcm) print "UNJUDGED " pf ":" xopen }
{
  line = $0; sub(/\r$/, "", line)
  if (!xml && line ~ /^[ \t]*#/) next
  # A line over the cap is not walked: it is read as written, and reported, so it can never be what made a file clean.
  if (length(line) > 4096) print "UNJUDGED " FILENAME ":" FNR
  # # is a comment in shell and rules files; <!-- --> is a comment in XML only (a zone file), never in a script.
  line = xml ? cut_xml(line) : cut_hash(line)
  if (line ~ /^[ \t]*$/) next
  if (line ~ /^\*[a-z]+/) { tbl = line; sub(/^\*/, "", tbl); sub(/[^a-z].*$/, "", tbl); next }
  if (line ~ /^COMMIT/) { tbl = ""; next }
  if (tbl == "filter" && line ~ /^:(INPUT|FORWARD)[ \t]+ACCEPT/) { print "LEGACY " FILENAME ":" FNR; next }
  if (line ~ /(^|[^A-Za-z0-9_])ip6?tables/ && line ~ /(-P|--policy)[ \t]+(INPUT|FORWARD)[ \t]+ACCEPT/) { print "LEGACY " FILENAME ":" FNR; next }
  if (line ~ /^[ \t]*DEFAULT_(INPUT|FORWARD)_POLICY[ \t]*=[ \t]*["\047]?ACCEPT/) { print "LEGACY " FILENAME ":" FNR; next }
  if (line ~ /(^|[^A-Za-z0-9_])ufw[ \t]+default[ \t]+allow[ \t]+(incoming|routed|forward)/) { print "LEGACY " FILENAME ":" FNR; next }
  if (line ~ /<zone[ \t][^>]*target=["\047](%%)?ACCEPT(%%)?["\047]/ && FILENAME !~ /(^|\/)trusted[^\/]*\.xml$/) print "LEGACY " FILENAME ":" FNR
}
'

NFT_SEL='hook[[:space:]]+(input|forward)|hook"?[[:space:]]*:[[:space:]]*"?(input|forward)'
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
    done <<< "$(printf '%s\n' "$nft_out" | sed -n -e 's/^BAD //p' -e 's/^NOCHAIN //p' -e 's/^UNJUDGED //p')"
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
      record "WARN" "P-604 Base chain default policy" "$cnt base chain(s) on the input or forward hook have no policy, policy accept, or a policy that nftables would not read as written (it is case-sensitive: drop, not DROP or a quoted drop or a number; and a policy may be stated once): nftables treats an unset policy as accept, so traffic no rule names is let through. Say policy drop and add named exceptions" "$(printf '%s\n' "$nft_pol" | _pq_show)"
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
    while IFS= read -r _bad; do
      [[ -n "$_bad" ]] && _fin_note_fail "${_bad%:*}"
    done <<< "$(printf '%s\n' "$leg_out" | sed -n 's/^UNJUDGED //p')"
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
