#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-606
name: Metadata Service and Egress
description: Finds the two network properties that decide where a compromised process can go. An instance whose metadata service does not require the token-based version (IMDSv2): an aws_instance, aws_launch_template or aws_launch_configuration (or the CloudFormation AWS::EC2::Instance, AWS::EC2::LaunchTemplate and AWS::AutoScaling::LaunchConfiguration) with no metadata_options or MetadataOptions block, with http_tokens optional or left out of the block, or with the response hop limit raised above 1; a server-side request forgery bug can then fetch the instance role's credentials from 169.254.169.254. And a security-group egress rule that allows every protocol to every destination, since egress is where stolen keys and data leave and where a compromised process fetches its next stage. A disabled metadata endpoint is clean, and a value that is a variable or a dynamic block is not guessed at. Newer images and account-level defaults may already require tokens, which a file cannot show.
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
frameworks: CIS-v8:4.4, CIS-v8:13.4, PCI-DSS:4.0:1.3.2, PCI-DSS:4.0:6.2.4, NIST-CSF:2.0:PR.IR, ISO-27001:2022:8.20, ISO-27001:2022:8.22
cwe: 918, 1188
tags: security-rings,ring2-network
false_positive_rate: high
performance_class: fast
origin: Reported by the Security Rings Cookbook (written 2026-12-10), chapter 4 recipe 4 (egress is where theft leaves, and the metadata endpoint is the first thing a server-side request forgery bug reaches), which cites the provider's instance metadata documentation: by default an instance accepts either version, the token-based version answers with an IP-level hop limit of 1, and an instance can be set to accept only that version. Re-checked here against the published CloudFormation resource specification (version 275.0.0): MetadataOptions exists on AWS::EC2::Instance and AWS::AutoScaling::LaunchConfiguration, and under LaunchTemplateData on a launch template. Not independently reproduced: the metadata service's behaviour on a live instance.
PRESTON_META

echo "P-606: Metadata Service and Egress"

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
# and no parsing is added for them: a line over 4096 characters, an HCL multi-line block comment that opens on a line
# holding ${ or %{ (quotes nested in an interpolation are not tracked), backtick template strings, a block comment still
# open at the end of its file, a dynamic block, and any attribute that is not a literal. // is a comment only in HCL; in
# CloudFormation YAML only # is. Not run: Terraform, CloudFormation or a real instance.

# Instance metadata options. The facts of one resource are collected (HCL by brace-matched block, CloudFormation by
# the indentation of its Type line) and judged when the resource ends, so a metadata_options block belongs to ITS
# resource and never to a neighbour. A value that is not a literal is not guessed at, and a dynamic block is
# skipped. Findings are IMDS file:line pairs.
AWK_IMDS='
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
# The value that follows the attribute name just matched, up to a comma, a closing brace or a comment: a flow mapping
# holds several attributes on one line, and the value of one is not the rest of the line.
function flowval(l,   v) {
  v = substr(l, RSTART + RLENGTH); sub(/^[ \t]*/, "", v)
  sub(/[ \t]*#.*$/, "", v); sub(/[ \t]*[,}].*$/, "", v)
  gsub(/["\047]/, "", v); sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v); return tolower(v)
}
function note_cand(n) { cn[curf]++; if (!(curf in cfl)) cfl[curf] = n }
function unclosed() { cn[curf]++; if (!(curf in cfl)) cfl[curf] = cmt_open }
function begin_res(line_no) { has_mo = 0; dyn_mo = 0; mo_line = 0; tok = ""; tok_line = 0; tok_unk = 0; hop = ""; hop_line = 0; hop_unk = 0; ep = ""; res_line = line_no }
# Every attribute on the line is read, in any order: one line can name the tokens, the endpoint and the hop limit.
function mo_facts(l) {
  if (match(l, /http_tokens[\047"]?[ \t]*[=:]/) || match(l, /httptokens[\047"]?[ \t]*:/)) {
    tok = flowval(l); tok_line = FNR
    if (tok != "optional" && tok != "required") tok_unk = 1
  }
  if (match(l, /http_endpoint[\047"]?[ \t]*[=:]/) || match(l, /httpendpoint[\047"]?[ \t]*:/)) ep = flowval(l)
  if (match(l, /http_put_response_hop_limit[\047"]?[ \t]*[=:]/) || match(l, /httpputresponsehoplimit[\047"]?[ \t]*:/)) {
    hop = flowval(l); hop_line = FNR
    if (hop !~ /^[0-9]+$/) hop_unk = 1
  }
}
function judge() {
  jn[curf]++
  if (!has_mo) { if (!dyn_mo) print "IMDS " curf ":" res_line; return }
  if (ep == "disabled") return
  if (tok == "optional") print "IMDS " curf ":" tok_line
  else if (tok == "" && !dyn_mo) print "IMDS " curf ":" mo_line
  if (!hop_unk && hop != "" && hop + 0 > 1) print "IMDS " curf ":" hop_line
}
FNR == 1 {
  if (started && yres) { judge(); yres = 0 }
  if (started && cmt_blk) unclosed()
  cmt_blk = 0
  started = 1; curf = FILENAME; hcl = (FILENAME ~ /\.tf$/); json = (FILENAME ~ /\.json$/); depth = 0; inres = 0; in_mo = 0; hd = ""; yres = 0
}
{
  line = $0; sub(/\r$/, "", line)
  if (hd != "") { if (trim(line) == hd) hd = ""; next }
  if (!cmt_blk && (line ~ /^[ \t]*#/ || (hcl && line ~ /^[ \t]*\/\//))) next
  if (!json) { line = uncomment(line, hcl); if (cap_hit) { cap_hit = 0; note_cand(FNR) }; if (line ~ /^[ \t]*$/) next }
  l = tolower(line)
  lq = l; gsub(/["\047]/, "", lq)
  if (hcl) {
    t = line; gsub(/"[^"]*"/, "\"\"", t); sub(/[ \t]*#.*$/, "", t)
    if (t ~ /<<[-~]?[A-Za-z_][A-Za-z0-9_]*[ \t]*$/) { hd = t; sub(/^.*<<[-~]?/, "", hd); hd = trim(hd) }
    if (depth == 0 && l ~ /^[ \t]*resource[ \t]+["\047]?(aws_instance|aws_launch_template|aws_launch_configuration)["\047]?([ \t]|$)/) note_cand(FNR)
    if (depth == 0 && line ~ /^[ \t]*resource[ \t]+"(aws_instance|aws_launch_template|aws_launch_configuration)"/) { inres = 1; in_mo = 0; begin_res(FNR) }
    else if (inres && depth >= 1) {
      if (l ~ /^[ \t]*dynamic[ \t]+"metadata_options"/) dyn_mo = 1
      if (depth == 1 && l ~ /^[ \t]*metadata_options[ \t]*\{/) { has_mo = 1; in_mo = 1; mo_line = FNR }
      else if (in_mo) mo_facts(l)
    }
    o = t; op = gsub(/[{]/, "&", o); o = t; cl = gsub(/[}]/, "&", o)
    prev = depth; depth += op - cl
    if (in_mo && prev == 2 && depth == 1) in_mo = 0
    if (depth <= 0) { if (inres) judge(); depth = 0; inres = 0; in_mo = 0 }
    next
  }
  # A Type that names one of the three resources is a candidate in any quoting or layout; only a plain YAML
  # layout is read, so a JSON template, a flow mapping or a trailing comma leaves a candidate unjudged.
  if (lq ~ /type[ \t]*:[ \t]*aws::(ec2::instance|ec2::launchtemplate|autoscaling::launchconfiguration)/) note_cand(FNR)
  # Terraform written as JSON names the same resources as quoted keys, which this parser does not read.
  if (json && lq ~ /aws_(instance|launch_template|launch_configuration)/) note_cand(FNR)
  if (l ~ /^[ \t]*resource[ \t]+["\047]?aws_(instance|launch_template|launch_configuration)/) note_cand(FNR)
  if (json) next
  if (lq ~ /^[ \t]*type:[ \t]*aws::(ec2::instance|ec2::launchtemplate|autoscaling::launchconfiguration)[ \t]*$/) {
    if (yres) judge()
    yres = 1; yti = ind(line); begin_res(FNR); next
  }
  if (yres) {
    if (lq !~ /^[ \t]*$/ && ind(line) < yti) { judge(); yres = 0; next }
    if (lq ~ /^[ \t]*metadataoptions[ \t]*:/) {
      has_mo = 1; mo_line = FNR
      fv = lq; sub(/^[ \t]*metadataoptions[ \t]*:[ \t]*/, "", fv)
      if (fv != "") mo_facts(fv)
      next
    }
    mo_facts(lq)
  }
}
END {
  if (started && yres) judge()
  if (started && cmt_blk) unclosed()
  for (f in cn) if (cn[f] > jn[f]) print "UNJUDGED " f ":" cfl[f]
}
'

# Egress. A rule that allows every protocol to every destination is judged by its own attributes (HCL by
# brace-matched block, CloudFormation by list item or standalone resource); an attribute that is not a literal is
# not guessed at. Findings are EGRESS file:line pairs, at the line that names the open destination.
AWK_EGRESS='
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
function reset_rule() { r_dir = ""; r_proto = ""; r_world = 0; r_wline = 0; r_unk = 0; incidr = 0 }
function eval_rule() {
  if (hcl) jn[curf]++
  if (r_dir == "egress" && r_world && !r_unk && (r_proto == "-1" || r_proto == "all")) print "EGRESS " curf ":" r_wline
  reset_rule()
}
function hcl_attr(l,   v) {
  if (l ~ /^[ \t]*(ip_)?protocol[ \t]*=/) {
    v = l; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]*(#.*)?$/, "", v); gsub(/"/, "", v)
    if (v ~ /^(tcp|-1|all|udp|icmp|icmpv6|[0-9]+)$/) r_proto = v; else r_unk = 1
    return
  }
  if (l ~ /^[ \t]*type[ \t]*=[ \t]*"(ingress|egress)"/) { r_dir = (l ~ /egress/) ? "egress" : "ingress"; return }
  if (l ~ /^[ \t]*(cidr_blocks|ipv6_cidr_blocks)[ \t]*=/) incidr = 1
  if (l ~ /^[ \t]*(cidr_ipv4|cidr_ipv6)[ \t]*=/) { if (l ~ /"(0\.0\.0\.0\/0|::\/0)"/ && !r_world) { r_world = 1; r_wline = FNR }; return }
  if (incidr) {
    if (l ~ /"(0\.0\.0\.0\/0|::\/0)"/ && !r_world) { r_world = 1; r_wline = FNR }
    if (l ~ /\]/) incidr = 0
  }
}
function yaml_attr(l,   v) {
  if (match(l, /ipprotocol[\047"]?:[ \t]*[\047"]?[a-z0-9-]+/)) { v = substr(l, RSTART, RLENGTH); sub(/^[^:]*:[ \t]*[\047"]?/, "", v); r_proto = v }
  if (l ~ /cidrip[\047"]?:[ \t]*[\047"]?0\.0\.0\.0\/0/ || l ~ /cidripv6[\047"]?:[ \t]*[\047"]?::\/0/) { if (!r_world) { r_world = 1; r_wline = FNR } }
}
FNR == 1 {
  if (started && yitem) eval_rule()
  if (started && cmt_blk) unclosed()
  cmt_blk = 0
  started = 1; curf = FILENAME; hcl = (FILENAME ~ /\.tf$/); json = (FILENAME ~ /\.json$/); depth = 0; res_type = ""; in_nested = 0; hd = ""; yitem = 0; ydir = ""; ylist_ind = -1; loose_sg = 0
  reset_rule()
}
{
  line = $0; sub(/\r$/, "", line)
  if (hd != "") { if (trim(line) == hd) hd = ""; next }
  if (!cmt_blk && (line ~ /^[ \t]*#/ || (hcl && line ~ /^[ \t]*\/\//))) next
  if (!json) { line = uncomment(line, hcl); if (cap_hit) { cap_hit = 0; note_cand(FNR) }; if (line ~ /^[ \t]*$/) next }
  l = tolower(line)
  lq = l; gsub(/["\047]/, "", lq)
  if (hcl) {
    t = line; gsub(/"[^"]*"/, "\"\"", t); sub(/[ \t]*#.*$/, "", t)
    if (t ~ /<<[-~]?[A-Za-z_][A-Za-z0-9_]*[ \t]*$/) { hd = t; sub(/^.*<<[-~]?/, "", hd); hd = trim(hd) }
    # A candidate is a rule, in any quoting or layout: a standalone rule resource, and inside a security group an
    # ingress or egress block, a list assignment or a dynamic block. Only a rule that is read counts as judged.
    if (depth == 0 && l ~ /^[ \t]*resource[ \t]/) loose_sg = (l ~ /^[ \t]*resource[ \t]+["\047]?aws_security_group["\047]?([ \t]|$)/)
    if (depth == 0 && l ~ /^[ \t]*resource[ \t]+["\047]?aws_(security_group_rule|vpc_security_group_egress_rule)["\047]?([ \t]|$)/) note_cand(FNR)
    if (loose_sg && depth == 1 && l ~ /^[ \t]*(dynamic[ \t]+)?["\047]?(ingress|egress)["\047]?[ \t]*([={]|$)/) note_cand(FNR)
    if (depth == 0 && line ~ /^[ \t]*resource[ \t]+"[A-Za-z0-9_]+"/) {
      res_type = line; sub(/^[ \t]*resource[ \t]+"/, "", res_type); sub(/".*$/, "", res_type)
      reset_rule(); in_nested = 0
      if (res_type == "aws_vpc_security_group_egress_rule") r_dir = "egress"
    } else if (depth >= 1) {
      if (res_type == "aws_security_group" && depth == 1 && line ~ /^[ \t]*(ingress|egress)[ \t]*\{/) {
        in_nested = 1; reset_rule(); r_dir = (line ~ /^[ \t]*egress/) ? "egress" : "ingress"
      } else if (in_nested || res_type == "aws_security_group_rule" || res_type == "aws_vpc_security_group_egress_rule") hcl_attr(l)
    }
    o = t; op = gsub(/[{]/, "&", o); o = t; cl = gsub(/[}]/, "&", o)
    prev = depth; depth += op - cl
    if (in_nested && depth == 1 && prev == 2) { eval_rule(); in_nested = 0 }
    if (depth <= 0) {
      if (res_type == "aws_security_group_rule" || res_type == "aws_vpc_security_group_egress_rule") eval_rule()
      depth = 0; res_type = ""; in_nested = 0; loose_sg = 0
    }
    next
  }
  # A SecurityGroupIngress or SecurityGroupEgress key, or a Type naming a standalone rule, is a candidate in any
  # quoting or layout; only a plain YAML layout is read (JSON, an inline flow list, a trailing comma are not).
  if (lq ~ /securitygroup(ingress|egress)[ \t]*:/ || lq ~ /type[ \t]*:[ \t]*aws::ec2::securitygroup(ingress|egress)/) note_cand(FNR)
  # Terraform written as JSON names the same resources as quoted keys, which this parser does not read.
  if (json && lq ~ /aws_(security_group|vpc_security_group_egress_rule)/) note_cand(FNR)
  if (l ~ /^[ \t]*resource[ \t]+["\047]?aws_(security_group|vpc_security_group_egress_rule)/) note_cand(FNR)
  if (json) next
  if (lq ~ /^[ \t]*securitygroupegress[ \t]*:[ \t]*$/) { if (yitem) { eval_rule(); yitem = 0 }; jn[curf]++; ydir = "egress"; ylist_ind = ind(line); next }
  if (lq ~ /^[ \t]*securitygroupingress[ \t]*:[ \t]*$/) { if (yitem) { eval_rule(); yitem = 0 }; jn[curf]++; ydir = "ingress"; ylist_ind = ind(line); next }
  if (lq ~ /^[ \t]*type:[ \t]*aws::ec2::securitygroup(egress|ingress)[ \t]*$/) {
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

IMDS_SEL='aws_instance|aws_launch_template|aws_launch_configuration|AWS::EC2::Instance|AWS::EC2::LaunchTemplate|AWS::AutoScaling::LaunchConfiguration'
EGRESS_SEL='aws_security_group|aws_vpc_security_group_egress_rule|SecurityGroupEgress|AWS::EC2::SecurityGroup'

imds_files="$(_pq_files -i "$IMDS_SEL" "${_PQ_CONF[@]}")"
if [[ -z "$imds_files" ]]; then
  record "SKIP" "P-606 Instance metadata service" "No instance, launch template or launch configuration found"
else
  imds_out=""; _fin_awk imds_out "$imds_files" "$AWK_IMDS"
  while IFS= read -r _u; do
    [[ -n "$_u" ]] && _fin_note_fail "${_u%:*}"
  done <<< "$(printf '%s\n' "$imds_out" | sed -n 's/^UNJUDGED //p')"
  imds_hits="$(printf '%s\n' "$imds_out" | sed -n 's/^IMDS //p')"
  if [[ -n "$imds_hits" ]]; then
    cnt=$(printf '%s\n' "$imds_hits" | wc -l | tr -d ' ')
    record "WARN" "P-606 Instance metadata service" "$cnt instance or launch-template setting(s) do not require the token-based metadata service (no metadata_options, http_tokens optional or left out) or raise the response hop limit above 1: a server-side request forgery bug can fetch the instance role's credentials from 169.254.169.254. Require http_tokens and leave the hop limit at 1 unless a container workload demonstrably needs more. A newer image or an account-level default may already require tokens, which a file cannot show" "$(printf '%s\n' "$imds_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-606 Instance metadata service" "Every instance and launch template requires the token-based metadata service with a hop limit of 1, or disables the endpoint"
  fi
fi

egress_files="$(_pq_files -i "$EGRESS_SEL" "${_PQ_CONF[@]}")"
if [[ -z "$egress_files" ]]; then
  record "SKIP" "P-606 Unrestricted egress" "No security group found"
else
  egress_out=""; _fin_awk egress_out "$egress_files" "$AWK_EGRESS"
  while IFS= read -r _u; do
    [[ -n "$_u" ]] && _fin_note_fail "${_u%:*}"
  done <<< "$(printf '%s\n' "$egress_out" | sed -n 's/^UNJUDGED //p')"
  egress_hits="$(printf '%s\n' "$egress_out" | sed -n 's/^EGRESS //p')"
  if [[ -n "$egress_hits" ]]; then
    cnt=$(printf '%s\n' "$egress_hits" | wc -l | tr -d ' ')
    record "WARN" "P-606 Unrestricted egress" "$cnt security-group egress rule(s) allow every protocol to every destination: egress is where stolen keys and data leave and where a compromised process fetches its next stage. Default-deny with named exceptions (an egress proxy, a prefix list, the package mirror) is the stronger posture; an allow-all egress is the usual default, so this is advisory" "$(printf '%s\n' "$egress_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-606 Unrestricted egress" "No security-group egress rule allows every protocol to every destination"
  fi
fi

_fin_parse_report "P-606"
