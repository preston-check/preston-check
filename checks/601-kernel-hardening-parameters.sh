#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-601
name: Kernel Hardening Parameters
description: Finds sysctl files that set a weakening value for the kernel parameters a hardened host depends on, after applying sysctl's own precedence (a later assignment replaces an earlier one; drop-ins under sysctl.d are applied in byte order and etc/sysctl.conf after them). Reports an explicit kernel.kptr_restrict, kernel.dmesg_restrict, kernel.unprivileged_bpf_disabled, kernel.yama.ptrace_scope, fs.protected_hardlinks or fs.protected_symlinks of 0, fs.suid_dumpable of 1 or 2, net.ipv4.conf.all.rp_filter or default.rp_filter of 0, net.ipv4.tcp_syncookies of 0, net.ipv4.conf.all or default.accept_redirects of 1, net.ipv4.conf.all.accept_source_route of 1, and net.ipv4.ip_forward of 1 unless that assignment is declared a router, gateway, NAT, VPN, Kubernetes or container host, which only an annotation comment directly above it (preston-check: router, gateway, nat, vpn, k8s, kubernetes, docker or container-host, and nothing else on the line) or a path component that is exactly one of those words can do; free comment text never does. Keys written with slashes, with a leading dash, and with comments are read; glob keys (net.ipv4.conf.*.rp_filter, * and ? within one dot-separated component) apply to every audited key they match, an explicit assignment of a key is never overridden by a glob wherever the glob sits (systemd-sysctl and procps sysctl both do this), the later of two explicit assignments or of two globs wins, and a bare -key line keeps a key out of every glob. A key that is hardened explicitly and weakened by a later glob is reported too, labelled as a file-order finding, because a loader that applied lines in order would apply the glob. A line with no equals sign, or an audited key whose value is not a plain decimal number, is a parse problem, never a pass; a file that sets no audited key is a skip. Missing keys are not reported.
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
origin: The Security Rings Cookbook (written 2026-12-10), chapter 6 recipe 2, reports that a sysctl file states intent and the running kernel is what matters, and that the two drift apart when a file is not applied or a later drop-in overrides it; its hardened file sets twelve keys, and its own audit of a throwaway container's live kernel found five of them failing (kptr_restrict, unprivileged_bpf_disabled, rp_filter, ip_forward and a missing ptrace_scope). The parse rules (a leading dash, slash keys, # and ; comments) are the cookbook's reading of the sysctl documentation and were not re-run here; the glob and exclusion precedence was re-run against systemd-sysctl and procps sysctl (see the comment block above AWK_SYSCTL) and corrects the earlier reading. This check reads files, not a kernel.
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
# ip_forward = 1 is reported unless that assignment is declared a router, gateway, NAT, VPN, Kubernetes or container host.
# Two declarations count and nothing else: an annotation comment directly above the assignment whose whole text is
# "preston-check:" and one of router, gateway, nat, vpn, k8s, kubernetes, docker, container-host (a blank line, or any
# assignment, between the comment and the line ends it; other comment lines in the same block do not), and a path
# component (relative to the scan root) that is exactly one of those words, as a directory or as a file name without
# .conf and without a leading NN- ordering prefix. Free comment text such as "no forwarding here" or "forward-looking"
# is not a declaration, and neither is an annotation written after the value: sysctl reads everything after the equals
# sign as the value, so that line is a parse problem (RAN: the kernel reads the leading number and applies it, see below).
#
# Values and globs. An audited key (or a glob that names one) must be assigned a plain decimal number: anything else (a
# word, leading zeros, hexadecimal, a sign, a quote, a trailing comment) is a parse problem, never a pass, and does not
# replace the value in force here. RAN 2026-12-11 (Linux 7.0.14, systemd-sysctl 257.13, procps sysctl 4.0.4): the kernel
# does NOT refuse all of these. "0 # why", "0 ; why", "00", "0x0", " 0" and "0 junk" are all written as 0, by both
# loaders and by a direct write to /proc; "+0" is refused. The check therefore does not judge such a line (it cannot know
# what every kernel reads from trailing text, and a hardened-looking line may be applied as weak): it is unjudged, so the
# file is a WARN under Parser coverage and cannot be a PASS. A key with a * or ? is a glob in the sense of sysctl.d(5): it is
# expanded against the audited key list (which is the only list this check cares about), and each wildcard stays inside
# one dot-separated component like a path glob. A [ in a key is a bracket glob, which is not modelled and is a parse
# problem.
#
# Which assignment is in force when a key is named more than once. RAN in privileged containers, against
# net.ipv4.conf.{all,default,lo}.rp_filter, with a glob line and an explicit line in both orders, in one file and in two
# files, and with etc/sysctl.conf:
#   RAN  systemd-sysctl 257 (Debian 13), systemd-sysctl 249 (Ubuntu 22.04), procps sysctl 4.0.4 (Debian 13) and
#        procps sysctl 4.0.2 (Debian 12; procps by `sysctl --system` and `-p`): an explicit assignment of a key is NEVER
#        overridden by a glob, whichever of the two comes first (sysctl.d(5): "Keys for which an explicit pattern exists
#        will be excluded from any glob matching"); the later of two explicit assignments wins, the later of two globs
#        wins, and a glob applies to every key that has no explicit assignment.
#   RAN  procps sysctl 3.3.17 (Debian 11) and busybox sysctl 1.37 do not support globs: the glob line is refused ("cannot
#        stat", "unknown key") and an explicit line applies.
#   RAN  a bare -key line keeps the key out of every glob wherever it sits (systemd-sysctl 257, procps sysctl 4.0.4 and
#        4.0.2). After an explicit assignment of the same key it cancels that assignment under systemd-sysctl 257 and 249
#        (the key is never written) and does nothing under procps sysctl (the value stays applied); the explicit value is
#        kept in the report because one loader applies it.
#   RAN  a GLOB in a bare exclusion excludes nothing (systemd-sysctl 257.13, procps sysctl 4.0.4, 2026-12-11): with a weak
#        glob net.ipv4.conf.*.rp_filter = 0, -net.ipv4.conf.?*.rp_filter in a later file, an earlier file or the same file
#        (before or after) and -net.ipv4.conf.[a]*.rp_filter leave all and default at 0 under both loaders. The one
#        exception is an exclusion with the glob's own text, -net.ipv4.conf.*.rp_filter: systemd-sysctl replaces the glob
#        entry with it and writes nothing, procps ignores it and applies the glob. Only a plain key is therefore honoured;
#        a glob exclusion neither excludes nor deletes, and a weak glob beside it is reported (one loader applies it).
#   RAN  systemd-sysctl 257 on Debian did not read /etc/sysctl.conf; `sysctl --system` applies it after sysctl.d, the order
#        modelled here.
#   NOT RUN  systemd-sysctl before 249 or a patched one, toybox, and container runtimes or init scripts that apply sysctl
#        lines themselves.
# The earlier version of this check let the later of a glob and an explicit line win, which no loader that was run does:
# `net.ipv4.conf.all.rp_filter = 0` followed by `net.ipv4.conf.*.rp_filter = 1` read as hardened while all stays 0.
# Two readings are therefore judged for every key, and a weak value under either is reported: explicit-wins (above, an
# ordinary finding at the line that sets the value) and file order (the later of the last explicit and the last glob
# assignment wins; no loader that was run does this). A key that is weak only under file order is still reported, at the
# glob's line, and the message says how many keys are weak only that way, so a hardened explicit line that a later weak
# glob would undo on a loader that applies lines in order is not read as safe, and nobody is told that systemd-sysctl
# applies it.
#
# Stated limits (what this does not judge, and how each is reported):
#   - A value that is not a plain decimal number is a parse problem (above), not a finding, even when the kernel applies it.
#   - A glob in a bare exclusion is ignored, because no loader honours it (above); a [ in an assignment key is a parse problem.
#   - Drop-ins in different sysctl.d directories (etc, run, usr/lib) are judged as separate sets. RAN 2026-12-11: both
#     loaders merge them by file name across directories (a later-sorting name wins) and /etc/NAME masks /usr/lib/NAME.
#     A weak value that a later-sorting or masking file in another directory hardens is therefore still reported (a
#     conservative false positive); a weak value that is in force is not missed, because the line that wins the merge is
#     also the last assignment of its own directory.
#   - The running kernel, values applied by init scripts or container runtimes, and loaders other than systemd-sysctl and
#     procps sysctl are not read (NOT RUN: systemd before 249, toybox, busybox for globs).
#
# Files: *.conf whose path (relative to the scan root) contains "sysctl", including sysctl.conf and sysctl.d drop-ins.
# A file counts as a sysctl file only if it holds a line that looks like a kernel, net, fs or vm key followed by an
# assignment (or by a bare number, which is a malformed assignment worth reporting) or a bare -key exclusion line (RAN: one in
# a file of its own keeps the key out of a glob in another file), so an unrelated .conf under such a
# path is ignored; the awk program reads each file itself, which means an unreadable file is
# reported, and names arrive as data on stdin, never inside the program or the environment.
AWK_SYSCTL='
function emit(kind, loc, detail) { printf "%s\t%s\t%s\n", kind, loc, detail }
function clear() {
  split("", val); split("", vloc); split("", vseq); split("", vhost)
  split("", gv); split("", gloc); split("", gseq); split("", ghost); split("", excl)
  seq = 0
}
function hostword(w) { return (w == "router" || w == "gateway" || w == "nat" || w == "vpn" || w == "k8s" || w == "kubernetes" || w == "docker" || w == "container-host") }
# A host class is declared by a path component that is exactly one of the words (a directory, or the file name without
# .conf and an ordering prefix such as 90-), never by what a comment happens to say.
function pathhost(rel,   n, c, i, b) {
  n = split(rel, c, "/")
  for (i = 1; i < n; i++) if (hostword(c[i])) return 1
  b = c[n]; sub(/\.conf$/, "", b); sub(/^[0-9]+-/, "", b)
  return hostword(b)
}
# ... or by an annotation comment that says nothing else: the whole comment is "preston-check:" and one of the words.
function annot(t,   s) {
  s = substr(t, 2); sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s)
  return (s ~ /^preston-check:[ \t]*(router|gateway|nat|vpn|k8s|kubernetes|docker|container-host)$/)
}
# One dot-separated component of a glob against one component of a key: * is any run, ? is one character. Iterative, with
# a single backtrack point. The pattern is bounded first: it needs at least as many literal and ? characters as the key
# component has, so a hostile pattern is refused by counting, and runs of stars collapse to one.
function cglob(p, s,   t, pl, sl, pi, si, star, mark, c) {
  t = p; gsub(/\*/, "", t); sl = length(s)
  if (length(t) > sl) return 0
  gsub(/\*+/, "*", p)
  pl = length(p); pi = 1; si = 1; star = 0; mark = 0
  while (si <= sl) {
    c = (pi <= pl) ? substr(p, pi, 1) : ""
    if (c == "*") { star = pi; mark = si; pi++ }
    else if (c != "" && (c == "?" || c == substr(s, si, 1))) { pi++; si++ }
    else if (star > 0) { pi = star + 1; mark++; si = mark }
    else return 0
  }
  while (pi <= pl && substr(p, pi, 1) == "*") pi++
  return (pi > pl)
}
# A glob does not cross a dot (a path separator to the kernel): the key and the pattern need the same number of components.
function gmatch(pat, key,   np, nk, pc, kc, i) {
  nk = split(key, kc, ".")
  np = split(pat, pc, ".")
  if (np != nk) return 0
  for (i = 1; i <= np; i++) if (!cglob(pc[i], kc[i])) return 0
  return 1
}
# The audited keys a key names, in ex[1..n]: the key itself when it is audited, or every audited key a glob matches.
function expand(k,   i, n) {
  split("", ex); n = 0
  if (k !~ /[*?]/) { if (k in isaud) ex[++n] = k; return n }
  for (i = 1; i <= naud; i++) if (gmatch(k, aud[i])) ex[++n] = aud[i]
  return n
}
# The value in force for a key under the two readings described above: explicit-wins (eV at eL) and file order (oV at oL).
# The ip_forward host-class declaration belongs to the candidate line, so it is read per reading.
function finish(   i, a, hasv, hasg, eV, eL, eH, oV, oL, oH, ew, ow) {
  for (i = 1; i <= naud; i++) {
    a = aud[i]; hasv = (a in val); hasg = (a in gv)
    if (!hasv && !hasg) continue
    if (hasv) { eV = val[a]; eL = vloc[a]; eH = vhost[a] }
    else { eV = gv[a]; eL = gloc[a]; eH = ghost[a] }
    oV = eV; oL = eL; oH = eH
    if (hasv && hasg && gseq[a] > vseq[a]) { oV = gv[a]; oL = gloc[a]; oH = ghost[a] }
    emit("JUDGED", eL, a)
    ew = (eV ~ weakre[a]) && !(a == "net.ipv4.ip_forward" && eH)
    ow = (oV ~ weakre[a]) && !(a == "net.ipv4.ip_forward" && oH)
    if (ew) emit("WEAK", eL, a)
    else if (ow) emit("WEAKO", oL, a)
  }
  clear()
}
function procfile(f, rel,   line, nb, rc, i, j, t, p, k, v, loc, isrel, ph, pend, n, a, isg) {
  nb = 0; split("", buf)
  while ((rc = (getline line < f)) > 0) { nb++; buf[nb] = line }
  if (rc < 0) { emit("UNREAD", f, ""); close(f); return }
  close(f)
  isrel = 0
  for (i = 1; i <= nb; i++) {
    t = buf[i]; sub(/^[ \t]+/, "", t)
    if (t ~ /^-?(kernel|net|fs|vm)[.\/][^ \t=]*([ \t]*=|[ \t]+-?[0-9])/) { isrel = 1; break }
    if (t ~ /^-(kernel|net|fs|vm)[.\/][^ \t=]*[ \t\r]*$/) { isrel = 1; break }
  }
  if (!isrel) return
  emit("FILE", f, "")
  ph = pathhost(rel); pend = 0
  for (i = 1; i <= nb; i++) {
    loc = f ":" i
    t = buf[i]; sub(/\r$/, "", t); sub(/^[ \t]+/, "", t); sub(/[ \t]+$/, "", t)
    if (t == "") { pend = 0; continue }
    if (t ~ /^[#;]/) { if (annot(t)) pend = 1; continue }
    if (t ~ /^\{[%#]/) continue
    p = index(t, "=")
    if (p == 0) {
      if (substr(t, 1, 1) == "-" && t !~ /[ \t]/) {
        k = substr(t, 2); gsub(/\//, ".", k)
        # RAN: a glob in an exclusion excludes nothing (see the header), so only a plain key is honoured.
        if (k !~ /[*?[]/) {
          n = expand(k)
          for (j = 1; j <= n; j++) { a = ex[j]; excl[a] = 1; delete gv[a]; delete gloc[a]; delete gseq[a]; delete ghost[a] }
        }
      } else emit("PARSE", loc, "")
      pend = 0; continue
    }
    k = substr(t, 1, p - 1); v = substr(t, p + 1)
    sub(/[ \t]+$/, "", k); sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v)
    sub(/^-/, "", k); gsub(/\//, ".", k)
    if (index(k, "[") > 0) { emit("PARSE", loc, ""); pend = 0; continue }
    n = expand(k)
    if (n > 0) {
      if (v !~ /^(0|[1-9][0-9]*)$/) emit("PARSE", loc, "")
      else {
        seq++; isg = (k ~ /[*?]/)
        for (j = 1; j <= n; j++) {
          a = ex[j]
          if (!isg) { val[a] = v; vloc[a] = loc; vseq[a] = seq; vhost[a] = (pend || ph) ? 1 : 0 }
          else if (!(a in excl)) { gv[a] = v; gloc[a] = loc; gseq[a] = seq; ghost[a] = (pend || ph) ? 1 : 0 }
        }
      }
    }
    pend = 0
  }
}
BEGIN {
  FS = "\t"
  naud = split("kernel.kptr_restrict kernel.dmesg_restrict kernel.unprivileged_bpf_disabled kernel.yama.ptrace_scope fs.protected_hardlinks fs.protected_symlinks fs.suid_dumpable net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter net.ipv4.tcp_syncookies net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects net.ipv4.conf.all.accept_source_route net.ipv4.ip_forward", aud, " ")
  for (i = 1; i <= naud; i++) { isaud[aud[i]] = 1; weakre[aud[i]] = "^0$" }
  weakre["fs.suid_dumpable"] = "^[12]$"
  weakre["net.ipv4.conf.all.accept_redirects"] = "^1$"
  weakre["net.ipv4.conf.default.accept_redirects"] = "^1$"
  weakre["net.ipv4.conf.all.accept_source_route"] = "^1$"
  weakre["net.ipv4.ip_forward"] = "^1$"
}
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
    | LC_ALL=C sort; echo "@rc=${PIPESTATUS[0]}.${PIPESTATUS[1]}.${PIPESTATUS[2]}")"
  _rc="${_o##*@rc=}"
  [[ "$_rc" == "0.0.0" ]] || _fin_note_fail "$SRC"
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

_p601_weak="$(printf '%s\n' "$_p601_out" | grep -E "^WEAKO?${_p601_tab}" | cut -f2 | LC_ALL=C sort -u || true)"
_p601_keys="$(printf '%s\n' "$_p601_out" | grep -E "^WEAKO?${_p601_tab}" | cut -f3 | LC_ALL=C sort -u | tr '\n' ' ' | sed 's/ $//')"
_p601_ord=$(printf '%s\n' "$_p601_out" | grep -c "^WEAKO${_p601_tab}" || true)
_p601_note=""
if [[ "$_p601_ord" -gt 0 ]]; then
  _p601_kn="keys"; [[ "$_p601_ord" -eq 1 ]] && _p601_kn="key"
  _p601_note="; for $_p601_ord $_p601_kn the value is weak only if a later wildcard line overrides an explicit assignment, which systemd-sysctl and procps sysctl do not do but a loader that applies lines in order would"
fi
_p601_files=$(printf '%s\n' "$_p601_out" | grep -c "^FILE${_p601_tab}" || true)
_p601_judged=$(printf '%s\n' "$_p601_out" | grep -c "^JUDGED${_p601_tab}" || true)

if [[ -n "$_p601_weak" ]]; then
  n=$(printf '%s\n' "$_p601_weak" | grep -c .)
  record "WARN" "P-601 Kernel hardening parameters" "$n explicit weak value(s) after sysctl precedence (${_p601_keys}): these keys limit what hostile code can learn and reach once it runs${_p601_note}" "$(printf '%s\n' "$_p601_weak" | _pq_show)"
elif [[ -z "$_FIN_PARSE_BAD" ]]; then
  if [[ "$_p601_judged" -gt 0 ]]; then
    record "PASS" "P-601 Kernel hardening parameters" "$_p601_files sysctl file(s) read; no explicit weak value among the audited keys (a missing key is not judged)"
  elif [[ "$_p601_files" -gt 0 ]]; then
    record "SKIP" "P-601 Kernel hardening parameters" "$_p601_files sysctl file(s) found, none sets an audited key"
  else
    record "SKIP" "P-601 Kernel hardening parameters" "No sysctl configuration found"
  fi
fi

_fin_parse_report "P-601"
