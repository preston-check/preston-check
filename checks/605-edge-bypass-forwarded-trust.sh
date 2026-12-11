#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-605
name: Edge Bypass and Forwarded-Header Trust
description: Finds two ways the edge stops being a boundary. A client address taken from a forwarded header that any peer may write: Express and Fastify trust proxy set to true or to 0.0.0.0/0, Koa app.proxy true, nginx set_real_ip_from 0.0.0.0/0 or ::/0 together with real_ip_header X-Forwarded-For or X-Real-IP, a Gunicorn or Uvicorn forwarded-allow-ips of *, Traefik forwardedHeaders.insecure or a trusted range of 0.0.0.0/0, and a Caddy trusted_proxies of 0.0.0.0/0. And an origin reachable without the edge: Terraform or CloudFormation that configures an edge in front of it (a CloudFront distribution, a proxied Cloudflare record, a Cloudflare tunnel) while a security group admits 0.0.0.0/0 or ::/0 on port 80 or 443 and nothing in the repository binds the origin to the edge (an AWS managed prefix list, authenticated origin pulls or a client certificate, a secret origin header). A public load balancer behind CloudFront is a legitimate pattern that the cookbook ranks below a private origin; the finding says so and a binding anywhere in the repository silences it. Not reported: a hop count in trust proxy, a private trusted range, an ingress open on other ports, a cloudflared tunnel without a catch-all rule (cloudflared validates that itself and refuses the file).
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
frameworks: CIS-v8:12.2, CIS-v8:13.10, PCI-DSS:4.0:1.3.1, PCI-DSS:4.0:6.4.1, NIST-CSF:2.0:PR.IR, ISO-27001:2022:8.20, ISO-27001:2022:8.22
cwe: 348, 290
tags: security-rings,ring1-edge
false_positive_rate: high
performance_class: fast
origin: Reported by the Security Rings Cookbook (written 2026-12-10), chapter 3 recipe 3 (a bypassable WAF is not a ring: the origin address must be assumed known, and its own behaviour must keep it safe, with a ladder from no public listener, through an allowlist of the edge's shared ranges, to a secret header or a per-zone certificate) and recipe 5 (client-address truth: a spoofed forwarding header from a peer that is not the edge is never read). Taken from the cookbook and the provider documentation it cites; not independently reproduced here.
PRESTON_META

echo "P-605: Edge Bypass and Forwarded-Header Trust"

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
# and no parsing is added for them: a line over 4096 characters, a forwardedHeaders mapping or a trust proxy array still
# open at the end of its file, an HCL multi-line block comment that opens on a line holding ${ or %{ (quotes nested in an
# interpolation are not tracked), backtick template strings, and anything built at run time. // is a comment only in
# JavaScript, Go, Java and the like (chosen by file extension) and in HCL; in a Dockerfile, a shell script or nginx
# configuration it is a path. Not run: Traefik, nginx, Express, Gunicorn, CloudFormation or Terraform.

# A client address read from a forwarded header is only as true as the peers allowed to write it. Findings are
# TRUST, NGXW (nginx set_real_ip_from for the whole internet) and NGXH (nginx real_ip_header naming a forwarded
# header) file:line pairs; an NGXW line only counts when some file reads the address from such a header. A line can
# hold several things to judge (several forwardedHeaders mappings, several nginx directives, several list elements),
# so every one is read, never the first or the last. UNJUDGED marks a forwardedHeaders mapping that is still open at
# the end of its file.
AWK_FWD='
function ind(s,  m) { m = s; sub(/[^ \t].*$/, "", m); return length(m) }
# uncomment:begin (byte-identical in P-605 and P-606; the structure test enforces it)
# Cuts a comment off a line, outside quotes, and returns what is left: a setting is never read from a comment (a
# trailing "# http_endpoint = disabled" is not one, and neither is a commented-out CIDR). mode says what a comment
# is: 1 HCL, which has # and // anywhere outside a string and /* */ blocks that run across lines (cmt_blk is carried
# to the next line, cmt_open is the line that opened it); 2 a language with // comments (JavaScript, Go, Java and the
# like), which has # and // at the start of a word; 0 every other format (shell, YAML, nginx, TOML, Dockerfile), which
# has # at the start of a word only, because // there is a path or a URL. A quote opens a string unless a letter or
# digit comes right before it (an apostrophe), and a backslash escapes inside "...".
# Limits, stated and not guessed at: quotes nested inside an HCL ${ } interpolation are not tracked, so a multi-line
# block comment that opens on a line holding ${ or %{ is not judged (cap_hit is set); backtick template strings, and
# /* */ outside HCL (a glob such as dist/* is not a comment) are not tracked. A line over 4096 characters is not
# walked (the cost on hostile input stays bounded): it comes back unchanged with cap_hit set, and the caller reports
# it as not judged.
function uncomment(s, mode,   hclf, slash, i, n, ch, nx, pv, q, out, e) {
  hclf = (mode == 1); slash = (mode == 1 || mode == 2)
  n = length(s); out = ""; q = ""; i = 1
  if (cmt_blk) {
    e = index(s, "*/")
    if (e == 0) return ""
    i = e + 2; cmt_blk = 0
  }
  if (n - i + 1 > 4096) { cap_hit = 1; return substr(s, i) }
  for (; i <= n; i++) {
    ch = substr(s, i, 1); nx = substr(s, i + 1, 1); pv = (i == 1) ? " " : substr(s, i - 1, 1)
    if (q != "") {
      out = out ch
      if (ch == "\\" && q == "\"") { out = out nx; i++ }
      else if (ch == q) q = ""
      continue
    }
    if (ch == "\"" || (ch == "\047" && !hclf && pv !~ /[A-Za-z0-9_]/)) { q = ch; out = out ch; continue }
    if (ch == "#" && (hclf || pv ~ /[ \t]/)) break
    if (ch == "/" && nx == "/" && slash && (hclf || pv ~ /[ \t]/)) break
    if (hclf && ch == "/" && nx == "*") {
      e = index(substr(s, i + 2), "*/")
      if (e == 0) { cmt_blk = 1; cmt_open = FNR; if (index(s, "${") || index(s, "%{")) cap_hit = 1; break }
      i = i + e + 2; out = out " "; continue
    }
    out = out ch
  }
  return out
}
# uncomment:end
function emit() { if (!hit) { hit = 1; print "TRUST " FILENAME ":" FNR } }
function flow_scan(s) {
  if (s ~ /insecure[ \t]*[:=][ \t]*true/ || s ~ /0\.0\.0\.0\/0|::\/0/) emit()
}
# A forwardedHeaders mapping written inline is read character by character, because only the characters say where it
# ends: a } inside a quoted string or after a # is text, not the end. fdep is the number of braces open, fq the quote
# that is open (a string may run on to the next line), and FTXT the text this call covered on the line, quotes dropped
# and a # comment cut. It returns the position after the brace that closes the mapping, or 0 when the line ends with
# the mapping still open.
function flow_read(s, from,   i, n, ch) {
  n = length(s); FTXT = ""
  for (i = from; i <= n; i++) {
    ch = substr(s, i, 1)
    if (fq != "") {
      if (ch == "\\" && fq == "\"") { FTXT = FTXT substr(s, i + 1, 1); i++; continue }
      if (ch == fq) fq = ""; else FTXT = FTXT ch
      continue
    }
    if (ch == "\047" || ch == "\"") { fq = ch; continue }
    if (ch == "#" && (i == 1 || substr(s, i - 1, 1) ~ /[ \t]/)) return 0
    if (ch == "{") fdep++
    else if (ch == "}") { fdep--; if (fdep == 0) return i + 1 }
    FTXT = FTXT ch
  }
  return 0
}
# Whether a list of trusted ranges trusts every peer: a range of 0.0.0.0/0 or ::/0 anywhere in it.
function wild(v) { return (v ~ /(^|[^0-9.])(0\.0\.0\.0\/0|::\/0)/) }
# A trust proxy list written as an array can run over several lines (tpd: it is still open, tpline: where it opened).
function tp_array(s,   e) {
  e = index(s, "]")
  if (e == 0) { if (!tpd) tpline = FNR; tpd = 1; return wild(s) }
  tpd = 0; return wild(substr(s, 1, e - 1))
}
# The value of a trust proxy setting: an array, a quoted string (a comma-separated list is one string, read to its closing
# quote), or a bare token. Returns 1 when it trusts every peer.
function tp_value(v,   c, i) {
  sub(/^[ \t]+/, "", v)
  if (v == "") return 0
  c = substr(v, 1, 1)
  if (c == "[") return tp_array(substr(v, 2))
  if (c == "\047" || c == "\"") { v = substr(v, 2); i = index(v, c); if (i > 0) v = substr(v, 1, i - 1); return wild(v) }
  sub(/[);].*$/, "", v)
  return wild(v)
}
FNR == 1 {
  if (inf && hflow) print "UNJUDGED " pf ":" hopen
  if (inf && tpd) print "UNJUDGED " pf ":" tpline
  tpd = 0; tpnext = 0; tpy = -1
  inf = 1; pf = FILENAME
  hdr = 0; hdr_ind = 0; toml = 0; hflow = 0; fdep = 0; fq = ""
  # // is a comment only in a language that has it; in a Dockerfile, a shell script or nginx it is a path.
  slc = (FILENAME ~ /\.(js|jsx|mjs|cjs|ts|tsx|mts|cts|go|java|kt|kts|scala|groovy|rs|cs|php|c|cc|cpp|h|hpp|swift|dart)$/) ? 2 : 0
}
{
  line = $0; sub(/\r$/, "", line)
  if (line ~ /^[ \t]*#/ || (slc && line ~ /^[ \t]*(\/\/|\*|\/\*)/)) next
  if (!hflow) { line = uncomment(line, slc); if (cap_hit) { cap_hit = 0; print "UNJUDGED " pf ":" FNR } }
  l = tolower(line)
  lq = l; gsub(/["\047]/, "", lq)
  hit = 0; pos = 1
  # The rest of a mapping left open by an earlier line, then every further forwardedHeaders mapping on this line.
  if (hflow) {
    p = flow_read(l, 1); flow_scan(FTXT)
    if (p > 0) { hflow = 0; pos = p }
  }
  while (!hflow && pos <= length(l) && match(substr(l, pos), /forwardedheaders["\047]?[ \t]*[:=][ \t]*[{]/)) {
    st = pos + RSTART + RLENGTH - 1
    fdep = 1; fq = ""; hopen = FNR
    p = flow_read(l, st); flow_scan(FTXT)
    if (p == 0) hflow = 1; else pos = p
  }
  if (l ~ /trust[ \t_]*proxy[\047"]?[ \t]*[,:=][ \t]*[\[\047"]*(true|0\.0\.0\.0\/0|::\/0)([^a-z0-9_.]|$)/) { emit(); next }
  # A trust proxy list names every trusted range, and 0.0.0.0/0 or ::/0 anywhere in it trusts every peer, whether it is an
  # array, one comma-separated string, or items on the lines after the key. A value on the next line is read when it comes.
  if (tpd) { if (tp_array(l)) { emit(); next } }
  else if (tpnext) {
    if (l !~ /^[ \t]*$/) { tpnext = 0; if (tp_value(l)) { emit(); next } }
  }
  if (tpy >= 0 && l !~ /^[ \t]*$/) {
    if (l ~ /^[ \t]*-/ && ind(line) >= tpy) { if (wild(l)) { emit(); next } }
    else tpy = -1
  }
  tpl = l; nloop = 0
  while (match(tpl, /trust[ \t_]*proxy[\047"]?[ \t]*[,:=][ \t]*/)) {
    if (++nloop > 64) { print "UNJUDGED " pf ":" FNR; break }
    tsep = substr(tpl, RSTART, RLENGTH); tv = substr(tpl, RSTART + RLENGTH); tpl = tv
    if (tv ~ /^[ \t]*$/) { tpnext = FNR; if (tsep ~ /:/) tpy = ind(line); continue }
    if (tp_value(tv)) { emit(); next }
  }
  if (l ~ /app\.proxy[ \t]*=[ \t]*true([^a-z0-9_]|$)/) { emit(); next }
  if (l ~ /enable\([\047"]trust[ \t_]*proxy[\047"]\)/) { emit(); next }
  if (l ~ /forwarded[-_]allow[-_]ips[ \t=:,\047"]+\*/) { emit(); next }
  # Gunicorn and Uvicorn take a comma-separated list, and a * in any position trusts every peer.
  # A quoted value runs to its closing quote, where whitespace is part of an element. A bare value is a shell word or an
  # environment-file value, and a * directly after a comma and then whitespace is a wildcard element followed by the next
  # word, so it is read as one. Every occurrence on the line is read.
  rest = l; nloop = 0
  while (match(rest, /forwarded[-_]allow[-_]ips[ \t=:,\047"]+/)) {
    if (++nloop > 64) { print "UNJUDGED " pf ":" FNR; break }
    fsep = substr(rest, RSTART, RLENGTH); fv = substr(rest, RSTART + RLENGTH); rest = fv
    sub(/[ \t]#.*$/, "", fv); sub(/[\047"].*$/, "", fv)
    qd = (fsep ~ /[\047"]/)
    if (qd ? (fv ~ /(^|,)[ \t]*\*[ \t]*(,|$)/) : (fv ~ /(^|,)[ \t]*\*([ \t]|,|$)/)) { emit(); next }
  }
  if (l ~ /forwardedheaders\.insecure[ \t]*[=:][ \t]*true/) { emit(); next }
  if (l ~ /trusted_proxies[^#]*(0\.0\.0\.0\/0|::\/0)/) { emit(); next }
  # nginx allows several directives on a line, and a line can hold both halves of the pair.
  ngx = 0
  if (l ~ /(^|[;{}])[ \t]*set_real_ip_from[ \t]+(0\.0\.0\.0\/0|::\/0)[ \t]*;/) { print "NGXW " FILENAME ":" FNR; ngx = 1 }
  if (l ~ /(^|[;{}])[ \t]*real_ip_header[ \t]+(x-forwarded-for|x-real-ip)[ \t]*;/) { print "NGXH " FILENAME ":" FNR; ngx = 1 }
  if (ngx) next
  if (l ~ /^\[.*forwardedheaders\][ \t]*$/) { toml = 1; hdr = 0; next }
  if (l ~ /^\[/) toml = 0
  if (lq ~ /^[ \t]*forwardedheaders[ \t]*:[ \t]*$/) { hdr = 1; hdr_ind = ind(line); next }
  if (hdr && l !~ /^[ \t]*$/ && ind(line) <= hdr_ind) hdr = 0
  if (hdr || toml) {
    if (lq ~ /insecure[ \t]*[:=][ \t]*true/ || lq ~ /0\.0\.0\.0\/0|::\/0/) emit()
  }
}
END { if (inf && hflow) print "UNJUDGED " pf ":" hopen; if (inf && tpd) print "UNJUDGED " pf ":" tpline }
'

# The origin side of the edge. EDGE marks an edge configured in front of an origin, BIND marks evidence that the
# origin is bound to it (a prefix list inside an ingress rule, authenticated origin pulls or a client certificate,
# a header check inside a listener rule: evidence counts only where it binds, never because the word appears
# somewhere in the repository), and OPEN marks a security-group rule that admits the whole internet on port 80 or 443 (or on
# every port). The rule is judged by its own attributes, in HCL by brace-matched block and in CloudFormation by
# list item or standalone resource; an attribute that is not a literal is not guessed at.
AWK_ORIGIN='
function ind(s,  m) { m = s; sub(/[^ \t].*$/, "", m); return length(m) }
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
# uncomment:begin (byte-identical in P-605 and P-606; the structure test enforces it)
# Cuts a comment off a line, outside quotes, and returns what is left: a setting is never read from a comment (a
# trailing "# http_endpoint = disabled" is not one, and neither is a commented-out CIDR). mode says what a comment
# is: 1 HCL, which has # and // anywhere outside a string and /* */ blocks that run across lines (cmt_blk is carried
# to the next line, cmt_open is the line that opened it); 2 a language with // comments (JavaScript, Go, Java and the
# like), which has # and // at the start of a word; 0 every other format (shell, YAML, nginx, TOML, Dockerfile), which
# has # at the start of a word only, because // there is a path or a URL. A quote opens a string unless a letter or
# digit comes right before it (an apostrophe), and a backslash escapes inside "...".
# Limits, stated and not guessed at: quotes nested inside an HCL ${ } interpolation are not tracked, so a multi-line
# block comment that opens on a line holding ${ or %{ is not judged (cap_hit is set); backtick template strings, and
# /* */ outside HCL (a glob such as dist/* is not a comment) are not tracked. A line over 4096 characters is not
# walked (the cost on hostile input stays bounded): it comes back unchanged with cap_hit set, and the caller reports
# it as not judged.
function uncomment(s, mode,   hclf, slash, i, n, ch, nx, pv, q, out, e) {
  hclf = (mode == 1); slash = (mode == 1 || mode == 2)
  n = length(s); out = ""; q = ""; i = 1
  if (cmt_blk) {
    e = index(s, "*/")
    if (e == 0) return ""
    i = e + 2; cmt_blk = 0
  }
  if (n - i + 1 > 4096) { cap_hit = 1; return substr(s, i) }
  for (; i <= n; i++) {
    ch = substr(s, i, 1); nx = substr(s, i + 1, 1); pv = (i == 1) ? " " : substr(s, i - 1, 1)
    if (q != "") {
      out = out ch
      if (ch == "\\" && q == "\"") { out = out nx; i++ }
      else if (ch == q) q = ""
      continue
    }
    if (ch == "\"" || (ch == "\047" && !hclf && pv !~ /[A-Za-z0-9_]/)) { q = ch; out = out ch; continue }
    if (ch == "#" && (hclf || pv ~ /[ \t]/)) break
    if (ch == "/" && nx == "/" && slash && (hclf || pv ~ /[ \t]/)) break
    if (hclf && ch == "/" && nx == "*") {
      e = index(substr(s, i + 2), "*/")
      if (e == 0) { cmt_blk = 1; cmt_open = FNR; if (index(s, "${") || index(s, "%{")) cap_hit = 1; break }
      i = i + e + 2; out = out " "; continue
    }
    out = out ch
  }
  return out
}
# uncomment:end
function note_cand(n) { cn[curf]++; if (!(curf in cfl)) cfl[curf] = n }
function unclosed() { cn[curf]++; if (!(curf in cfl)) cfl[curf] = cmt_open }
function reset_rule() { r_dir = ""; r_from = ""; r_to = ""; r_proto = ""; r_world = 0; r_wline = 0; r_unk = 0; incidr = 0; r_bind = 0 }
function eval_rule(   f, t) {
  if (hcl) jn[curf]++
  if (r_dir == "ingress" && r_bind) print "BIND " curf ":" r_bind
  if (r_dir == "ingress" && r_world && !r_unk) {
    if (r_proto == "-1" || r_proto == "all") print "OPEN " curf ":" r_wline
    else if (r_proto == "tcp" && r_from != "" && r_to != "") {
      f = r_from + 0; t = r_to + 0
      if ((f <= 80 && t >= 80) || (f <= 443 && t >= 443)) print "OPEN " curf ":" r_wline
    }
  }
  reset_rule()
}
function num_attr(l, key,   v) {
  if (l !~ "^[ \t]*" key "[ \t]*=") return 0
  v = l; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]*(#.*)?$/, "", v)
  if (v ~ /^[0-9]+$/) { if (key == "from_port") r_from = v; else r_to = v }
  else r_unk = 1
  return 1
}
function hcl_attr(l,   v) {
  if (l ~ /^[ \t]*prefix_list_ids?[ \t]*=/) { r_bind = FNR; return }
  if (num_attr(l, "from_port")) return
  if (num_attr(l, "to_port")) return
  if (l ~ /^[ \t]*(ip_)?protocol[ \t]*=/) {
    v = l; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]*(#.*)?$/, "", v); gsub(/"/, "", v)
    if (v ~ /^(tcp|-1|all|udp|icmp|icmpv6|[0-9]+)$/) r_proto = v; else r_unk = 1
    return
  }
  if (l ~ /^[ \t]*type[ \t]*=[ \t]*"(ingress|egress)"/) { r_dir = (l ~ /ingress/) ? "ingress" : "egress"; return }
  if (l ~ /^[ \t]*(cidr_blocks|ipv6_cidr_blocks)[ \t]*=/) incidr = 1
  if (l ~ /^[ \t]*(cidr_ipv4|cidr_ipv6)[ \t]*=/) { if (l ~ /"(0\.0\.0\.0\/0|::\/0)"/ && !r_world) { r_world = 1; r_wline = FNR }; return }
  if (incidr) {
    if (l ~ /"(0\.0\.0\.0\/0|::\/0)"/ && !r_world) { r_world = 1; r_wline = FNR }
    if (l ~ /\]/) incidr = 0
  }
}
function yaml_attr(l,   v) {
  if (l ~ /sourceprefixlistid[ \t]*:/) r_bind = FNR
  if (match(l, /ipprotocol[\047"]?:[ \t]*[\047"]?[a-z0-9-]+/)) { v = substr(l, RSTART, RLENGTH); sub(/^[^:]*:[ \t]*[\047"]?/, "", v); r_proto = v }
  if (match(l, /fromport[\047"]?:[ \t]*[\047"]?[0-9]+/)) { v = substr(l, RSTART, RLENGTH); sub(/^[^:]*:[ \t]*[\047"]?/, "", v); r_from = v }
  if (match(l, /toport[\047"]?:[ \t]*[\047"]?[0-9]+/)) { v = substr(l, RSTART, RLENGTH); sub(/^[^:]*:[ \t]*[\047"]?/, "", v); r_to = v }
  if (l ~ /cidrip[\047"]?:[ \t]*[\047"]?0\.0\.0\.0\/0/ || l ~ /cidripv6[\047"]?:[ \t]*[\047"]?::\/0/) { if (!r_world) { r_world = 1; r_wline = FNR } }
}
FNR == 1 {
  if (started && yitem) eval_rule()
  if (started && cmt_blk) unclosed()
  cmt_blk = 0
  started = 1; curf = FILENAME; hcl = (FILENAME ~ /\.tf$/); json = (FILENAME ~ /\.json$/); depth = 0; res_type = ""; in_nested = 0; hd = ""; yitem = 0; ydir = ""; ylist_ind = -1; ylr = 0; ylr_ind = 0; loose_sg = 0
  reset_rule()
}
{
  line = $0; sub(/\r$/, "", line)
  if (hd != "") { if (trim(line) == hd) hd = ""; next }
  if (!cmt_blk && (line ~ /^[ \t]*#/ || (hcl && line ~ /^[ \t]*\/\//))) next
  if (!json) { line = uncomment(line, hcl); if (cap_hit) { cap_hit = 0; note_cand(FNR) }; if (line ~ /^[ \t]*$/) next }
  l = tolower(line)
  lq = l; gsub(/["\047]/, "", lq)
  if (l ~ /authenticated_origin_pull|ssl_client_certificate|ssl_verify_client/) print "BIND " FILENAME ":" FNR
  if (hcl) {
    t = line; gsub(/"[^"]*"/, "\"\"", t); sub(/[ \t]*#.*$/, "", t)
    if (t ~ /<<[-~]?[A-Za-z_][A-Za-z0-9_]*[ \t]*$/) { hd = t; sub(/^.*<<[-~]?/, "", hd); hd = trim(hd) }
    # A candidate is a rule, in any quoting or layout: a standalone rule resource, and inside a security group an
    # ingress or egress block, a list assignment or a dynamic block. Only a rule that is read counts as judged.
    if (depth == 0 && l ~ /^[ \t]*resource[ \t]/) loose_sg = (l ~ /^[ \t]*resource[ \t]+["\047]?aws_security_group["\047]?([ \t]|$)/)
    if (depth == 0 && l ~ /^[ \t]*resource[ \t]+["\047]?aws_(security_group_rule|vpc_security_group_ingress_rule)["\047]?([ \t]|$)/) note_cand(FNR)
    if (loose_sg && depth == 1 && l ~ /^[ \t]*(dynamic[ \t]+)?["\047]?(ingress|egress)["\047]?[ \t]*([={]|$)/) note_cand(FNR)
    if (depth == 0 && line ~ /^[ \t]*resource[ \t]+"[A-Za-z0-9_]+"/) {
      res_type = line; sub(/^[ \t]*resource[ \t]+"/, "", res_type); sub(/".*$/, "", res_type)
      reset_rule(); in_nested = 0
      if (res_type == "aws_cloudfront_distribution" || res_type ~ /^cloudflare_(zero_trust_)?tunnel(_cloudflared)?(_config)?$/) print "EDGE " FILENAME ":" FNR
      if (res_type == "aws_vpc_security_group_ingress_rule") r_dir = "ingress"
    } else if (depth >= 1) {
      if ((res_type == "cloudflare_record" || res_type == "cloudflare_dns_record") && l ~ /^[ \t]*proxied[ \t]*=[ \t]*true/) print "EDGE " FILENAME ":" FNR
      if ((res_type == "aws_lb_listener_rule" || res_type == "aws_alb_listener_rule") && l ~ /^[ \t]*http_header_name[ \t]*=/) print "BIND " FILENAME ":" FNR
      if (res_type == "aws_security_group" && depth == 1 && line ~ /^[ \t]*(ingress|egress)[ \t]*\{/) {
        in_nested = 1; reset_rule(); r_dir = (line ~ /^[ \t]*ingress/) ? "ingress" : "egress"
      } else if (in_nested || res_type == "aws_security_group_rule" || res_type == "aws_vpc_security_group_ingress_rule") hcl_attr(l)
    }
    o = t; op = gsub(/[{]/, "&", o); o = t; cl = gsub(/[}]/, "&", o)
    prev = depth; depth += op - cl
    if (in_nested && depth == 1 && prev == 2) { eval_rule(); in_nested = 0 }
    if (depth <= 0) {
      if (res_type == "aws_security_group_rule" || res_type == "aws_vpc_security_group_ingress_rule") eval_rule()
      depth = 0; res_type = ""; in_nested = 0; loose_sg = 0
    }
    next
  }
  if (lq ~ /type[ \t]*:[ \t]*aws::cloudfront::distribution/) print "EDGE " FILENAME ":" FNR
  # A SecurityGroupIngress or SecurityGroupEgress key, or a Type naming a standalone rule, is a candidate in any
  # quoting or layout; only a plain YAML layout is read (JSON, an inline flow list, a trailing comma are not).
  if (lq ~ /securitygroup(ingress|egress)[ \t]*:/ || lq ~ /type[ \t]*:[ \t]*aws::ec2::securitygroup(ingress|egress)/) note_cand(FNR)
  # Terraform written as JSON names the same resources as quoted keys, which this parser does not read.
  if (json && lq ~ /aws_(cloudfront_distribution|security_group|vpc_security_group_(ingress|egress)_rule|lb_listener_rule|alb_listener_rule)|cloudflare_(zero_trust_)?(tunnel|record|dns_record)/) note_cand(FNR)
  if (l ~ /^[ \t]*resource[ \t]+["\047]?(aws_(cloudfront_distribution|security_group|vpc_security_group_ingress_rule|lb_listener_rule|alb_listener_rule)|cloudflare_[a-z_]*(tunnel|record))/) note_cand(FNR)
  if (json) next
  # A header check in a listener rule is the only YAML place a secret origin header binds the origin.
  if (lq ~ /^[ \t]*type:[ \t]*aws::/) { ylr = (lq ~ /aws::elasticloadbalancingv2::listenerrule[ \t]*$/) ? 1 : 0; ylr_ind = ind(line) }
  else if (ylr && lq !~ /^[ \t]*$/ && ind(line) < ylr_ind) ylr = 0
  if (ylr && lq ~ /httpheadername[ \t]*:/) print "BIND " FILENAME ":" FNR
  if (lq ~ /^[ \t]*securitygroupingress[ \t]*:[ \t]*$/) { if (yitem) { eval_rule(); yitem = 0 }; jn[curf]++; ydir = "ingress"; ylist_ind = ind(line); next }
  if (lq ~ /^[ \t]*securitygroupegress[ \t]*:[ \t]*$/) { if (yitem) { eval_rule(); yitem = 0 }; jn[curf]++; ydir = "egress"; ylist_ind = ind(line); next }
  if (lq ~ /^[ \t]*type:[ \t]*aws::ec2::securitygroup(ingress|egress)[ \t]*$/) {
    if (yitem) eval_rule()
    jn[curf]++; yitem = 2; yind = ind(line); reset_rule(); r_dir = (lq ~ /egress[ \t]*$/) ? "egress" : "ingress"; next
  }
  if (yitem == 2) {
    if (lq !~ /^[ \t]*$/ && ind(line) < yind) { eval_rule(); yitem = 0 } else { yaml_attr(lq); next }
  }
  if (ydir != "") {
    if (lq !~ /^[ \t]*$/ && ind(line) <= ylist_ind && lq !~ /^[ \t]*-/) { if (yitem) eval_rule(); yitem = 0; ydir = "" }
    else if (lq ~ /^[ \t]*-[ \t]*/ && ind(line) >= ylist_ind && (!yitem || ind(line) <= yind)) {
      if (yitem) eval_rule()
      yitem = 1; yind = ind(line); reset_rule(); r_dir = ydir; yaml_attr(lq); next
    } else if (yitem) yaml_attr(lq)
  }
}
END {
  if (started && yitem) eval_rule()
  if (started && cmt_blk) unclosed()
  for (f in cn) if (cn[f] > jn[f]) print "UNJUDGED " f ":" cfl[f]
}
'

FWD_SEL='trust[ _-]?proxy|app\.proxy|set_real_ip_from|real_ip_header|forwarded[-_]allow[-_]ips|forwardedheaders|trusted_proxies'
ORIGIN_SEL='aws_cloudfront_distribution|cloudflare_|AWS::CloudFront::Distribution|aws_security_group|aws_vpc_security_group_ingress_rule|SecurityGroupIngress|prefix_list|origin-facing|authenticated_origin|ssl_client_certificate|ssl_verify_client|http_header_name|custom_header|SourcePrefixListId|OriginCustomHeaders'

fwd_files="$(_pq_files -i "$FWD_SEL" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" --include='nginx*' --include='.env' --include='*.env' --include='Caddyfile')"
if [[ -z "$fwd_files" ]]; then
  record "SKIP" "P-605 Forwarded client address trusted from any peer" "No proxy or forwarded-header configuration found"
else
  fwd_out=""; _fin_awk fwd_out "$fwd_files" "$AWK_FWD"
  # A forwardedHeaders mapping that never closes is not judgeable, whatever else is found.
  while IFS= read -r _u; do
    [[ -n "$_u" ]] && _fin_note_fail "${_u%:*}"
  done <<< "$(printf '%s\n' "$fwd_out" | sed -n 's/^UNJUDGED //p')"
  fwd_hits="$(printf '%s\n' "$fwd_out" | sed -n 's/^TRUST //p')"
  # An nginx set_real_ip_from for the whole internet is inert until some file reads the address from a header.
  if [[ -n "$(printf '%s\n' "$fwd_out" | sed -n 's/^NGXH //p')" ]]; then
    fwd_hits="$(printf '%s\n%s\n' "$fwd_hits" "$(printf '%s\n' "$fwd_out" | sed -n 's/^NGXW //p')" | sed '/^$/d')"
  fi
  if [[ -n "$fwd_hits" ]]; then
    cnt=$(printf '%s\n' "$fwd_hits" | wc -l | tr -d ' ')
    record "WARN" "P-605 Forwarded client address trusted from any peer" "$cnt setting(s) take the client address from a forwarded header that any peer may write (trust proxy true, set_real_ip_from 0.0.0.0/0, a forwarded-allow-ips of *, forwardedHeaders.insecure): a caller can set its own address and with it any rate limit or allow-list keyed on it. Trust the edge's own addresses, or a hop count" "$(printf '%s\n' "$fwd_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-605 Forwarded client address trusted from any peer" "No forwarded header is trusted from every peer"
  fi
fi

origin_files="$(_pq_files -i "$ORIGIN_SEL" "${_PQ_CONF[@]}")"
if [[ -z "$origin_files" ]]; then
  record "SKIP" "P-605 Origin reachable without the edge" "No edge or origin security-group configuration found"
else
  origin_out=""; _fin_awk origin_out "$origin_files" "$AWK_ORIGIN"
  # A file that names a security group rule list the parser did not read is not judgeable, whatever else is found.
  while IFS= read -r _u; do
    [[ -n "$_u" ]] && _fin_note_fail "${_u%:*}"
  done <<< "$(printf '%s\n' "$origin_out" | sed -n 's/^UNJUDGED //p')"
  origin_edge="$(printf '%s\n' "$origin_out" | sed -n 's/^EDGE //p' | head -1)"
  origin_bind="$(printf '%s\n' "$origin_out" | sed -n 's/^BIND //p' | head -1)"
  origin_open="$(printf '%s\n' "$origin_out" | sed -n 's/^OPEN //p')"
  if [[ -z "$origin_edge" ]]; then
    [[ "$_FIN_SITE_OK" -eq 1 ]] && record "SKIP" "P-605 Origin reachable without the edge" "No CDN, proxied record or tunnel is configured in front of an origin"
  elif [[ -n "$origin_open" ]]; then
    cnt=$(printf '%s\n' "$origin_open" | wc -l | tr -d ' ')
    origin_note=""
    [[ -n "$origin_bind" ]] && origin_note=" A binding exists elsewhere in the repository (a prefix list, a client certificate or a listener-rule header check) and was not shown to protect these rules: evidence on another resource does not close an open rule."
    record "WARN" "P-605 Origin reachable without the edge" "$cnt security-group rule(s) admit the whole internet on port 80 or 443 while an edge is configured: the origin address is public (DNS history, certificate transparency) and can be reached directly, so the edge only decorates.$origin_note Prefer a private origin or tunnel, then the edge's prefix list, then a secret header or per-zone client certificate. A public load balancer behind CloudFront is a recognised but weaker pattern" "$(printf '%s\n' "$origin_open" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    if [[ -n "$origin_bind" ]]; then
      record "PASS" "P-605 Origin reachable without the edge" "An edge is configured and the origin is bound to it (a prefix list inside an ingress rule, authenticated origin pulls or a client certificate, or a header check inside a listener rule), and no security-group rule admits the whole internet on port 80 or 443"
    else
      record "PASS" "P-605 Origin reachable without the edge" "An edge is configured and no security-group rule admits the whole internet on port 80 or 443"
    fi
  fi
fi

_fin_parse_report "P-605"
