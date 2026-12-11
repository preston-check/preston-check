#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-603
name: Container Privilege
description: Reads docker and podman run commands in shell scripts, Makefiles and CI definitions, Compose files and Kubernetes pod specs, and reports explicit privilege that widens what a container can touch. Privileged mode; a container runtime socket mounted (docker.sock, podman.sock, containerd.sock, or any directory that holds one, after resolving repeated slashes, dot and dot-dot; the -v form, the --mount form with its case-insensitive keys and the src alias, Compose long syntax and a Kubernetes hostPath; and docker's --use-api-socket); the host network, process or IPC namespace; an explicit root user (a plain decimal non-zero uid is the only form read as non-root, and a user name is never reported because the image decides what it means); added capabilities that amount to control of the host (SYS_ADMIN, ALL, NET_ADMIN, SYS_PTRACE, SYS_MODULE); and security options that switch the defaults off (seccomp or apparmor unconfined, no-new-privileges false, --read-only=false, allowPrivilegeEscalation true). A docker run command line is read with a closed option table taken from the Docker CLI: an option the table does not know, a shell expansion or glob before the image, a wrapper such as sh -c, env or xargs, or a global option before the subcommand makes the command unreadable, and it is reported as unreadable instead of guessed, because an unknown option that takes a value decides where the image name is and can hide every flag after it. Attached short-flag values are read as docker reads them (-u=0 and -v=SRC:DST lose one leading equals sign), a mount source that starts with an expansion of the project or home directory is judged by what follows the expansion, YAML anchors, tags and comments are stripped from values, and flow collections ({...} and [...]) are parsed; a flow value that cannot be parsed under an audited key is reported as unreadable, never judged clean. A missing hardening flag (--read-only, --cap-drop, --user) is not reported: the image or the runtime may supply it and a file cannot show that.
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
frameworks: CIS-v8:4.1, CIS-v8:4.8, CIS-v8:3.3, PCI-DSS:4.0:2.2.1, PCI-DSS:4.0:7.2.1, NIST-CSF:2.0:PR.PS, NIST-CSF:2.0:PR.AA, ISO-27001:2022:8.9, ISO-27001:2022:8.2
cwe: 250, 269, 732
tags: security-rings,ring4-host
false_positive_rate: medium
performance_class: fast
origin: Security Rings Cookbook (2026-12-10), chapter 6 recipe 4 (containers, read-only and without privilege), as reported by that cookbook: a container is a process with a view of the host, each default that widens that view is a way out (a writable root file system, every capability, privilege gain through set-uid programs, root inside, the host network or process table) and above all the runtime's socket, which is control of every container and often of the host. Its reference invocation and its auditor's rules (a closed option table, runtime-socket sources resolved after normalising the path, a plain decimal uid as the only non-root form) are the cookbook's; they were read here, not run, and the option table was taken from docker run --help of Docker 29.9.2, which also shows --use-api-socket, an option that bind-mounts the Docker API socket.
PRESTON_META

echo "P-603: Container Privilege"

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

# docker run is read with a closed option table (Docker CLI 29.9.2, `docker run --help`). A boolean option takes its value only
# through =; a value option takes the next word. Short options cluster (-it, -dit) and the last letter of a cluster may take
# a value (-itu 0). Anything the table does not know makes the command unreadable.
# Output: R file:line (a finding in a docker run command), U file:line (a command that could not be read).
AWK_RUN='
function nrm(p,   n, a, i, k, out) {
  for (i in NS) delete NS[i]
  n = split(p, a, "/"); k = 0
  for (i = 1; i <= n; i++) {
    if (a[i] == "" || a[i] == ".") continue
    if (a[i] == "..") { if (k > 0) k--; continue }
    NS[++k] = a[i]
  }
  out = ""
  for (i = 1; i <= k; i++) out = out "/" NS[i]
  return (out == "" ? "/" : out)
}
function sockbad(p,   q) {
  if (p !~ /^\//) return 0
  q = nrm(p)
  if (q == "/" || q == "/var" || q == "/var/run" || q == "/run") return 1
  if (q ~ /^\/(var\/)?run\/(docker|podman|containerd)$/ || q ~ /^\/(var\/)?run\/user(\/[0-9]+)?$/) return 1
  if (q ~ /\/(docker|podman|containerd)\.sock$/) return 1
  return 0
}
function istruth(v) { return (v == "true" || v == "True" || v == "TRUE" || v == "t" || v == "T" || v == "1") }
function isfalse(v) { return (v == "false" || v == "False" || v == "FALSE" || v == "f" || v == "F" || v == "0") }
function locof(pos,   i, r) { r = 1; for (i = 1; i <= npl; i++) if (PLO[i] <= pos) r = i; return accf ":" PLN[r] }
function flush() {
  if (have) { nt++; TP[nt] = tpos; T[nt] = cur; TQ[nt] = tq; TD[nt] = td; TQD[nt] = tqd; TC[nt] = tc; TG[nt] = tg; TS[nt] = 0 }
  cur = ""; have = 0; tq = 0; td = 0; tqd = 0; tc = 0; tg = 0
}
function tokenise(s,   i, n, c, nx, run) {
  nt = 0; i = 1; n = length(s); q = ""; cur = ""; have = 0; tq = 0; td = 0; tqd = 0; tc = 0; tg = 0
  while (i <= n) {
    c = substr(s, i, 1)
    if (!have && q == "" && c != " " && c != "\t") tpos = i - 1
    if (q == SQ) { if (c == SQ) q = ""; else cur = cur c; i++; continue }
    if (q == DQ) {
      if (c == DQ) { q = ""; i++; continue }
      if (c == "\\" && i < n) { nx = substr(s, i + 1, 1); if (nx == DQ || nx == "\\" || nx == "$" || nx == "`") { cur = cur nx; i += 2; continue } }
      if (c == "$") tqd = 1
      if (c == "`") tc = 1
      cur = cur c; i++; continue
    }
    if (c == " " || c == "\t") { flush(); i++; continue }
    if (c == SQ) { q = SQ; have = 1; tq = 1; i++; continue }
    if (c == DQ) { q = DQ; have = 1; tq = 1; i++; continue }
    if (c == "\\") { if (i < n) { cur = cur substr(s, i + 1, 1); have = 1; i += 2 } else i++; continue }
    if (c == "#" && !have) break
    if (c == ";" || c == "|" || c == "&" || c == "<" || c == ">" || c == "(" || c == ")") {
      flush(); run = ""
      while (i <= n && index(";|&<>()", substr(s, i, 1)) > 0) { run = run substr(s, i, 1); i++ }
      nt++; TP[nt] = i - 1; T[nt] = run; TS[nt] = 1; TQ[nt] = 0; TD[nt] = 0; TQD[nt] = 0; TC[nt] = 0; TG[nt] = 0
      continue
    }
    if (c == "$") td = 1
    if (c == "`") tc = 1
    if (c == "*" || c == "?" || c == "[" || c == "{" || c == "}" || (c == "~" && !have)) tg = 1
    cur = cur c; have = 1; i++
  }
  flush()
}
# A mount source that starts with an expansion of the project or home directory is judged by what follows it: the
# expansion becomes a fixed placeholder directory and the rest is resolved exactly as a literal path is. 0 = clean,
# 2 = a runtime socket, 1 = cannot be judged (any other expansion, a further $ or backtick in the rest, or a ..
# that climbs above the placeholder, which would land somewhere this check cannot know).
function expchk(v,   rest, n, a, i, d, q) {
  if (v ~ /^\$PWD/) rest = substr(v, 5)
  else if (v ~ /^\$HOME/) rest = substr(v, 6)
  else if (v ~ /^\$\{PWD\}/) rest = substr(v, 7)
  else if (v ~ /^\$\{HOME\}/) rest = substr(v, 8)
  else if (v ~ /^\$\((pwd|PWD)\)/) rest = substr(v, 7)
  else return 1
  if (index(rest, "$") > 0 || index(rest, "`") > 0) return 1
  if (rest != "" && substr(rest, 1, 1) != "/") return 1
  n = split(rest, a, "/"); d = 0
  for (i = 1; i <= n; i++) {
    if (a[i] == "" || a[i] == ".") continue
    if (a[i] == "..") { if (d == 0) return 1; d--; continue }
    d++
  }
  return (sockbad("/__preston_placeholder__" rest) ? 2 : 0)
}
function dyn(v) { return (index(v, "$") > 0 || index(v, "`") > 0) }
function audit(nm, val, hasv, loc,   u, a, na, i, k, v, w, src, typ, ks, q) {
  if (!auditedopt(nm)) return 0
  if (nm == "privileged" || nm == "read-only" || nm == "use-api-socket") {
    if (dyn(val)) return 1
    if (nm == "read-only") { if (hasv && isfalse(val)) print "R " loc; return 0 }
    if (!hasv || istruth(val)) print "R " loc
    return 0
  }
  if (nm == "volume") {
    if (index(val, ":") == 0) return 0
    src = val; sub(/:.*$/, "", src)
    if (dyn(src)) { q = expchk(src); if (q == 2) print "R " loc; return (q == 1) }
    if (sockbad(src)) print "R " loc
    return 0
  }
  if (nm == "mount") {
    if (index(val, DQ) > 0) return 1
    typ = ""; src = ""
    na = split(val, a, ",")
    for (i = 1; i <= na; i++) {
      k = a[i]; ks = k; sub(/=.*$/, "", ks); ks = tolower(ks); v = k; sub(/^[^=]*=/, "", v)
      if (ks == "type") typ = tolower(v)
      else if (ks == "source" || ks == "src") src = v
    }
    if (dyn(src)) { q = expchk(src); if (q == 2 && typ == "bind") print "R " loc; return (q == 1) }
    if (typ == "bind" && sockbad(src)) print "R " loc
    return 0
  }
  if (dyn(val)) return 1
  if (nm == "network" || nm == "net" || nm == "pid" || nm == "ipc") { if (val == "host") print "R " loc; return 0 }
  if (nm == "user") { u = val; sub(/:.*$/, "", u); if (u == "root" || u ~ /^\+?0+$/) print "R " loc; return 0 }
  if (nm == "cap-add") {
    na = split(val, a, ",")
    for (i = 1; i <= na; i++) { w = toupper(a[i]); sub(/^CAP_/, "", w); if (w == "SYS_ADMIN" || w == "ALL" || w == "NET_ADMIN" || w == "SYS_PTRACE" || w == "SYS_MODULE") print "R " loc }
    return 0
  }
  if (nm == "security-opt") {
    w = tolower(val)
    if (w ~ /^(seccomp|apparmor)[=:]unconfined$/ || w ~ /^no-new-privileges[=:](false|0)$/ || w ~ /^label[=:]disable$/ || w ~ /^systempaths[=:]unconfined$/) print "R " loc
    return 0
  }
  return 0
}
function auditedopt(nm) { return (nm == "privileged" || nm == "read-only" || nm == "use-api-socket" || nm == "volume" || nm == "mount" || nm == "network" || nm == "net" || nm == "pid" || nm == "ipc" || nm == "user" || nm == "cap-add" || nm == "security-opt") }
function parseopts(idx, loc,   k, k0, tk, nm, val, hasv, p, ch, rest, lnm, bad, last, att) {
  k = idx
  while (k <= nt) {
    k0 = k
    if (TS[k]) { print "U " loc; return k + 1 }
    tk = T[k]
    if (TD[k] || TC[k] || TG[k]) { print "U " loc; return nt + 1 }
    if (tk == "--") { k++; break }
    if (substr(tk, 1, 2) == "--") {
      hasv = (index(tk, "=") > 0)
      nm = substr(tk, 3); if (hasv) { val = nm; sub(/^[^=]*=/, "", val); sub(/=.*$/, "", nm) } else val = ""
      if (index(BOOLOPT, " --" nm " ") > 0) { }
      else if (index(VALOPT, " --" nm " ") > 0) {
        if (!hasv) {
          k++
          if (k > nt || TS[k]) { print "U " loc; return k + 1 }
          if (TD[k] || TC[k] || TG[k]) { print "U " loc; return nt + 1 }
          val = T[k]; hasv = 1
        }
      } else { print "U " loc; return nt + 1 }
      if (audit(nm, val, hasv, locof(TP[k0]))) { print "U " loc; return nt + 1 }
      k++; continue
    }
    if (substr(tk, 1, 1) == "-" && length(tk) > 1) {
      rest = substr(tk, 2); p = 1
      while (p <= length(rest)) {
        ch = substr(rest, p, 1)
        if (index("ditPq", ch) > 0) { p++; continue }
        if (index("acehlmpuvw", ch) > 0) {
          val = substr(rest, p + 1); att = 0
          if (substr(val, 1, 1) == "=") { val = substr(val, 2); att = 1 }
          if (val == "" && !att) {
            k++
            if (k > nt || TS[k]) { print "U " loc; return k + 1 }
            if (TD[k] || TC[k] || TG[k]) { print "U " loc; return nt + 1 }
            val = T[k]
          }
          lnm = (ch == "u") ? "user" : (ch == "v") ? "volume" : ""
          if (lnm != "") { if (audit(lnm, val, 1, locof(TP[k0]))) { print "U " loc; return nt + 1 } }
          break
        }
        print "U " loc; return nt + 1
      }
      k++; continue
    }
    break
  }
  if (k > nt || TS[k]) { print "U " loc; return k + 1 }
  if (TD[k] || TC[k] || TG[k]) { print "U " loc; return nt + 1 }
  last = (k == nt || TS[k + 1])
  if (TQD[k] && !last) { print "U " loc; return nt + 1 }
  return k + 1
}
function precheck(cs, i,   k, tk, prev) {
  tk = T[cs]; if (length(tk) > 1) sub(/^[@+-]+/, "", tk)
  if (tk == "echo" || tk == "printf" || tk == "cat" || tk == "grep" || tk == "man" || tk == "type" || tk == "which" || tk == "alias" || tk == "help" || tk == "read") return 2
  prev = ""
  for (k = cs; k < i; k++) {
    tk = T[k]; if (k == cs && length(tk) > 1) sub(/^[@+-]+/, "", tk)
    if (TQ[k] == 0 && (tk == "exec" || tk == "sudo" || tk == "-" || tk ~ /:$/ || tk == "if" || tk == "then" || tk == "elif" || tk == "else" || tk == "while" || tk == "until" || tk == "do" || tk == "!")) { prev = tk; continue }
    if (prev == "sudo" && (tk == "-E" || tk == "-n")) continue
    return 1
  }
  return 0
}
function scan(s,   i, j, k, cs, w, pc, loc) {
  if (s !~ /(docker|podman)/) return
  if (s ~ /(\$\(|`)[ \t]*(sudo[ \t]+)?(docker|podman)[ \t]+(container[ \t]+)?(run|create)/) { print "U " locof(0); return }
  tokenise(s)
  cs = 1; i = 1
  while (i <= nt) {
    if (TS[i]) { cs = i + 1; i++; continue }
    w = T[i]; if (i == cs && length(w) > 1) sub(/^[@+-]+/, "", w)
    loc = locof(TP[i])
    if (!TQ[i] && (w == "docker" || w == "podman" || w ~ /\/(docker|podman)$/)) {
      j = i + 1
      if (j <= nt && !TS[j] && T[j] == "container") j++
      if (j <= nt && !TS[j] && (T[j] == "run" || T[j] == "create")) {
        pc = precheck(cs, i)
        if (pc == 2) { i = j + 1; continue }
        if (pc == 1) { print "U " loc; i = j + 1; continue }
        i = parseopts(j + 1, loc); continue
      }
      if (i + 1 <= nt && !TS[i + 1] && substr(T[i + 1], 1, 1) == "-") {
        for (k = i + 1; k <= nt && !TS[k]; k++) if (T[k] == "run" || T[k] == "create") { print "U " loc; break }
      }
    }
    if (TQ[i] && T[i] ~ /(docker|podman)[ \t]+(container[ \t]+)?(run|create)/ && precheck(cs, i) != 2) print "U " loc
    i++
  }
}
BEGIN {
  SQ = "\047"; DQ = "\042"
  VALOPT = " --add-host --annotation --attach --blkio-weight --blkio-weight-device --cap-add --cap-drop --cgroup-parent --cgroupns --cidfile --cpu-period --cpu-quota --cpu-rt-period --cpu-rt-runtime --cpu-shares --cpus --cpuset-cpus --cpuset-mems --detach-keys --device --device-cgroup-rule --device-read-bps --device-read-iops --device-write-bps --device-write-iops --dns --dns-option --dns-search --domainname --entrypoint --env --env-file --expose --gpus --group-add --health-cmd --health-interval --health-retries --health-start-interval --health-start-period --health-timeout --hostname --ip --ip6 --ipc --isolation --label --label-file --link --link-local-ip --log-driver --log-opt --mac-address --memory --memory-reservation --memory-swap --memory-swappiness --mount --name --net --net-alias --network --network-alias --oom-score-adj --pid --pids-limit --platform --publish --pull --restart --runtime --security-opt --shm-size --stop-signal --stop-timeout --storage-opt --sysctl --tmpfs --ulimit --umask --user --userns --uts --volume --volume-driver --volumes-from --workdir "
  BOOLOPT = " --detach --disable-content-trust --help --init --interactive --no-healthcheck --oom-kill-disable --privileged --publish-all --quiet --read-only --rm --sig-proxy --tty --use-api-socket "
  nt = 0
}
FNR == 1 { if (acc != "") scan(acc); acc = ""; npl = 0 }
{
  line = $0; sub(/\r$/, "", line)
  st = line; sub(/^[ \t]+/, "", st)
  if (substr(st, 1, 1) == "#") next
  if (acc == "" && st == "") next
  if (acc == "") { npl = 0; accf = FILENAME }
  npl++; PLO[npl] = length(acc); PLN[npl] = FNR
  if (line ~ /\\$/) { t = line; sub(/\\$/, " ", t); acc = acc t; next }
  scan(acc line); acc = ""; npl = 0
}
END { if (acc != "") scan(acc) }
'

# Compose and Kubernetes: a line-based reader with an indentation stack. Explicit privilege is reported where it is
# written, so YAML anchors and merge keys (<<: *profile) are not expanded: nothing absent is judged, and a weak line in an
# anchor is still a weak line. (A service that merges a weak anchor and then overrides it locally is reported at the
# anchor; the override is not followed.) Output: C file:line (Compose-style key), K file:line (Kubernetes-style key).
AWK_YAML='
function nrm(p,   n, a, i, k, out) {
  for (i in NS) delete NS[i]
  n = split(p, a, "/"); k = 0
  for (i = 1; i <= n; i++) {
    if (a[i] == "" || a[i] == ".") continue
    if (a[i] == "..") { if (k > 0) k--; continue }
    NS[++k] = a[i]
  }
  out = ""
  for (i = 1; i <= k; i++) out = out "/" NS[i]
  return (out == "" ? "/" : out)
}
function sockbad(p,   q) {
  if (p !~ /^\//) return 0
  q = nrm(p)
  if (q == "/" || q == "/var" || q == "/var/run" || q == "/run") return 1
  if (q ~ /^\/(var\/)?run\/(docker|podman|containerd)$/ || q ~ /^\/(var\/)?run\/user(\/[0-9]+)?$/) return 1
  if (q ~ /\/(docker|podman|containerd)\.sock$/) return 1
  return 0
}
function unq(v,   t) {
  sub(/^[ \t]+/, "", v)
  while (v ~ /^[&!]/) { t = v; sub(/^[&!][^ \t]*/, "", t); sub(/^[ \t]+/, "", t); if (t == v) break; v = t }
  if (v ~ /^"/) { sub(/^"/, "", v); sub(/".*$/, "", v) }
  else if (v ~ /^\047/) { sub(/^\047/, "", v); sub(/\047.*$/, "", v) }
  else { sub(/(^|[ \t]+)#.*$/, "", v); sub(/[ \t]+$/, "", v) }
  return v
}
function yt(v,   w) { w = tolower(v); return (w == "true" || w == "yes" || w == "on") }
function yf(v,   w) { w = tolower(v); return (w == "false" || w == "no" || w == "off") }
function capbad(v,   w) { w = toupper(v); sub(/^CAP_/, "", w); return (w == "SYS_ADMIN" || w == "ALL" || w == "NET_ADMIN" || w == "SYS_PTRACE" || w == "SYS_MODULE") }
function secbad(v,   w) { w = tolower(v); return (w ~ /^(seccomp|apparmor)[=:]unconfined$/ || w ~ /^no-new-privileges[=:](false|0)$/ || w ~ /^label[=:]disable$/ || w ~ /^systempaths[=:]unconfined$/) }
function rootish(v,   u) { u = v; sub(/:.*$/, "", u); return (u == "root" || u ~ /^\+?0+$/) }
function parent(n,   m) { for (m = n - 1; m >= 0; m--) if (m in K) return K[m]; return "" }
function isscalarkey(kk) { return (kk == "privileged" || kk == "network_mode" || kk == "pid" || kk == "ipc" || kk == "hostNetwork" || kk == "hostPID" || kk == "hostIPC" || kk == "use_api_socket" || kk == "user" || kk == "runAsUser" || kk == "runAsNonRoot" || kk == "allowPrivilegeEscalation") }
function scalarkv(kk, rv, loc) {
  if (kk == "privileged") { if (yt(rv)) emit("", loc); return }
  if (kk == "network_mode" || kk == "pid" || kk == "ipc") { if (rv == "host") emit("", loc); return }
  if (kk == "hostNetwork" || kk == "hostPID" || kk == "hostIPC") { if (yt(rv)) emit("K", loc); return }
  if (kk == "use_api_socket") { if (yt(rv)) emit("C", loc); return }
  if (kk == "user") { if (sawsvc && !k8s && rootish(rv)) emit("C", loc); return }
  if (kk == "runAsUser") { if (rv ~ /^\+?0+$/) emit("K", loc); return }
  if (kk == "runAsNonRoot") { if (yf(rv)) emit("K", loc); return }
  if (kk == "allowPrivilegeEscalation") { if (yt(rv)) emit("K", loc); return }
}
function emit(c, loc) { print (c == "" ? (k8s ? "K" : "C") : c) " " loc }
function evalvol() {
  if (vsrc != "" && tolower(vtype) == "bind" && sockbad(vsrc)) emit("", vloc)
  vtype = ""; vsrc = ""; vloc = ""
}
function inlinelist(rv, kind, loc,   a, na, i, x) {
  x = rv; sub(/^\[/, "", x); sub(/\][ \t]*$/, "", x)
  na = split(x, a, ",")
  for (i = 1; i <= na; i++) {
    x = unq(a[i])
    if (kind == "cap" && capbad(x)) emit("", loc)
    if (kind == "sec" && secbad(x)) emit("", loc)
  }
}
# Flow collections ({...} and [...]) are the same data as block ones. They are read by an iterative parser with an
# explicit stack: depth is capped at 12, a value at 4096 characters and a multi-line value at 200 lines, and a value it
# cannot parse under an audited key (securityContext, capabilities, hostPath, volumes, a volume item, a service, a
# container list, cap_add, security_opt) is reported as unreadable (U), never judged clean. Keys under environment, labels,
# command and the like are data, not settings, and are not audited.
function noaudit(k) { return (k == "environment" || k == "env" || k == "labels" || k == "annotations" || k == "command" || k == "args" || k == "entrypoint" || k == "healthcheck" || k == "extra_hosts" || k == "sysctls") }
function flowaudited(k) { return (k == "securityContext" || k == "capabilities" || k == "hostPath" || k == "volumes" || k == "services" || k == "containers" || k == "initContainers" || k == "ephemeralContainers" || k == "cap_add" || k == "security_opt") }
function flowtext(raw,   t) {
  t = raw; sub(/^[ \t]+/, "", t)
  while (t ~ /^[&!]/) sub(/^[&!][^ \t]*[ \t]*/, "", t)
  return (t ~ /^[\[{]/) ? t : ""
}
function fscalar(t, i, n,   c, q, j, s, nx) {
  c = substr(t, i, 1); FQT = 0
  if (c == DQ || c == SQ) {
    q = c; j = i + 1; s = ""
    while (j <= n) {
      c = substr(t, j, 1)
      if (q == DQ && c == "\\") { s = s substr(t, j + 1, 1); j += 2; continue }
      if (c == q) {
        if (q == SQ && substr(t, j + 1, 1) == SQ) { s = s SQ; j += 2; continue }
        FSV = s; FEI = j + 1; FQT = 1; return 1
      }
      s = s c; j++
    }
    return 2
  }
  j = i; s = ""
  while (j <= n) {
    c = substr(t, j, 1)
    if (c == "," || c == "]" || c == "}") break
    if (c == ":") { nx = substr(t, j + 1, 1); if (nx == "" || nx == " " || nx == "\t" || nx == "," || nx == "]" || nx == "}") break }
    s = s c; j++
  }
  FSV = unq(s); FEI = j
  return 1
}
function flowval(k, v, d, loc) {
  if (FN[d]) return
  if (FVI[d]) { if (k == "type") FVT[d] = v; else if (k == "source" || k == "src") FVS[d] = v }
  if (isscalarkey(k)) { scalarkv(k, v, loc); return }
  if (k == "path" && FC[d] == "hostPath") { if (sockbad(v)) emit("K", loc); return }
  if ((k == "apiVersion" || k == "kind") && d == 1 && FC[1] == "") k8s = 1
}
function flowitem(cx, v, d, loc,   x) {
  if (FN[d]) return
  if (cx == "cap_add" || (cx == "add" && FC[d - 1] == "capabilities")) { if (capbad(v)) emit("", loc); return }
  if (cx == "security_opt") { if (secbad(v)) emit("", loc); return }
  if (cx == "volumes") { x = v; sub(/:.*$/, "", x); if (sockbad(x)) emit("", loc) }
}
# Returns 0 (parsed), 1 (cannot be read) or 2 (valid so far, more text needed).
function flowparse(t, ck, loc, asitem, par0,   n, i, c, d, r, cx, isvi, j, k) {
  n = length(t)
  if (n > 4096) return 1
  FC[0] = par0; d = 0; i = 1
  while (i <= n) {
    c = substr(t, i, 1)
    if (c == " " || c == "\t") { i++; continue }
    if (c == "&" || c == "!") {
      j = i; while (j <= n && substr(t, j, 1) != " " && substr(t, j, 1) != "\t") j++
      k = j; while (k <= n && (substr(t, k, 1) == " " || substr(t, k, 1) == "\t")) k++
      if (substr(t, k, 1) == "{" || substr(t, k, 1) == "[") { i = k; continue }
    }
    if (c == "{" || c == "[") {
      if (d >= 12) return 1
      if (d == 0) { cx = ck; isvi = (asitem && ck == "volumes" && c == "{") }
      else if (FK[d] == "m") { if (FX[d] != 0) return 1; cx = FP[d]; isvi = 0 }
      else { cx = FC[d]; isvi = (FC[d] == "volumes" && c == "{") }
      d++; FK[d] = (c == "{") ? "m" : "s"; FC[d] = cx; FP[d] = ""; FX[d] = 1; FVI[d] = isvi; FVT[d] = ""; FVS[d] = ""
      FN[d] = ((d > 1 && FN[d - 1]) || noaudit(cx)) ? 1 : 0
      if (d == 1 && cx == "services" && FIND0) sawsvc = 1
      i++; continue
    }
    if (c == "}" || c == "]") {
      if (d == 0) return 1
      if ((c == "}" && FK[d] != "m") || (c == "]" && FK[d] != "s")) return 1
      if (FVI[d] && FVS[d] != "" && tolower(FVT[d]) == "bind" && sockbad(FVS[d])) emit("", loc)
      d--
      if (d == 0) return 0
      if (FK[d] == "m") FX[d] = 2
      i++; continue
    }
    if (c == ",") { if (d == 0) return 1; if (FK[d] == "m") { FX[d] = 1; FP[d] = "" }; i++; continue }
    if (c == ":") { if (d > 0 && FK[d] == "m" && FX[d] == 3) { FX[d] = 0; i++; continue } return 1 }
    if (d == 0) return 1
    r = fscalar(t, i, n)
    if (r == 2) return 2
    if (FEI <= i) return 1
    i = FEI
    if (FK[d] == "m") {
      if (FX[d] == 1) { FP[d] = FSV; FX[d] = 3 }
      else if (FX[d] == 0) { flowval(FP[d], FSV, d, loc); FX[d] = 2 }
      else return 1
    } else flowitem(FC[d], FSV, d, loc)
  }
  return (d == 0) ? 0 : 2
}
function flowstart(raw, ck, loc, asitem, par0, aud,   r) {
  r = flowparse(raw, ck, loc, asitem, par0)
  if (r == 2) { fmode = 1; fbuf = raw; fck = ck; floc = loc; fitem = asitem; fpar = par0; fn = 1; faud = aud; return }
  if (r == 1 && aud) print "U " loc
}
BEGIN { SQ = "\047"; DQ = "\042" }
FNR == 1 {
  if (fmode && faud) print "U " floc
  fmode = 0
  if (mode == "vol") evalvol()
  for (m in K) delete K[m]
  mode = ""; modeind = -1; k8s = 0; sawsvc = 0; vtype = ""; vsrc = ""; vloc = ""; pk = ""
}
{
  line = $0; sub(/\r$/, "", line)
  st = line; sub(/^[ \t]+/, "", st)
  if (st == "" || substr(st, 1, 1) == "#") next
  if (fmode) {
    fbuf = fbuf " " st; fn++
    r = flowparse(fbuf, fck, floc, fitem, fpar)
    if (r == 2 && fn < 200) next
    if (r != 0 && faud) print "U " floc
    fmode = 0; next
  }
  n = length(line) - length(st)
  loc = FILENAME ":" FNR
  item = 0; body = st; n2 = n
  if (body ~ /^-([ \t]|$)/) { item = 1; b2 = body; sub(/^-[ \t]*/, "", b2); n2 = n + (length(body) - length(b2)); body = b2 }
  if (pk != "") {
    if (n > pind && !item && body !~ /:([ \t]|$)/) { scalarkv(pk, unq(body), ploc); pk = ""; next }
    pk = ""
  }
  if (mode != "" && ((item && n < modeind) || (!item && n <= modeind))) { if (mode == "vol") evalvol(); mode = "" }
  if ((mode == "cap" || mode == "sec") && item) {
    x = unq(body)
    if (mode == "cap" && capbad(x)) emit("", loc)
    if (mode == "sec" && secbad(x)) emit("", loc)
    next
  }
  if (item && flowtext(body) != "") {
    if (mode == "vol") evalvol()
    FIND0 = 0
    flowstart(flowtext(body), (mode == "vol" ? "volumes" : parent(n)), loc, 1, parent(n), (mode == "vol" || flowaudited(parent(n))))
    next
  }
  if (!item && flowtext(body) != "" && body ~ /^[\[{]/) {
    FIND0 = (n2 == 0)
    flowstart(flowtext(body), "", loc, 0, "", 1)
    next
  }
  if (mode == "vol" && item) {
    evalvol()
    if (body !~ /^(type|source|src|target|read_only|bind|volume|tmpfs|consistency)[ \t]*:([ \t]|$)/ && body !~ /^[A-Za-z0-9_.-]+[ \t]*:([ \t]|$)/ || body ~ /^[A-Za-z0-9_.-]+:[^ \t]/) {
      x = unq(body); sub(/:.*$/, "", x)
      if (sockbad(x)) emit("", loc)
      next
    }
  }
  if (!match(body, /^([A-Za-z0-9_.-]+|"[^"]*"|\047[^\047]*\047)[ \t]*:([ \t]|$)/)) next
  ci = index(body, ":")
  kk = substr(body, 1, ci - 1); sub(/[ \t]+$/, "", kk); gsub(/["\047]/, "", kk)
  rv = unq(substr(body, ci + 1))
  K[n2] = kk
  for (m in K) if (m + 0 > n2) delete K[m]
  raw = substr(body, ci + 1)
  if (flowtext(raw) != "") {
    FIND0 = (n2 == 0)
    flowstart(flowtext(raw), kk, loc, 0, parent(n2), (flowaudited(kk) || parent(n2) == "services"))
    next
  }
  if (n2 == 0 && kk == "services") sawsvc = 1
  if (n2 == 0 && (kk == "apiVersion" || kk == "kind")) k8s = 1
  if (isscalarkey(kk)) { if (rv == "") { pk = kk; pind = n2; ploc = loc } else scalarkv(kk, rv, loc); next }
  if (kk == "cap_add" || (kk == "add" && parent(n2) == "capabilities")) {
    if (rv == "") { mode = "cap"; modeind = n2 } else inlinelist(rv, "cap", loc)
    next
  }
  if (kk == "security_opt") {
    if (rv == "") { mode = "sec"; modeind = n2 } else inlinelist(rv, "sec", loc)
    next
  }
  if (kk == "volumes" && rv == "") { mode = "vol"; modeind = n2; vtype = ""; vsrc = ""; vloc = ""; next }
  if (mode == "vol" && kk == "type") { vtype = rv; next }
  if (mode == "vol" && (kk == "source" || kk == "src")) { vsrc = rv; vloc = loc; next }
  if (kk == "path" && parent(n2) == "hostPath") { if (sockbad(rv)) emit("K", loc); next }
}
END { if (fmode && faud) print "U " floc; if (mode == "vol") evalvol() }
'

RUN_FILES="$(_pq_files -i '(docker|podman)[^#]*[[:space:]](run|create)([[:space:]]|$)' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" --include='*.mk' | grep -vE '(^|/)Dockerfile[^/]*$' || true)"
YAML_FILES="$(_pq_files -i 'privileged|network_mode|cap_add|security_opt|hostnetwork|hostpid|hostipc|hostpath|runasuser|runasnonroot|allowprivilegeescalation|capabilities|use_api_socket|(^|[[:space:]{,])(pid|ipc|user|volumes)[[:space:]]*:' --include='*.yml' --include='*.yaml')"

if [[ -z "$RUN_FILES" && -z "$YAML_FILES" ]]; then
  record "SKIP" "P-603 Container privilege" "No docker or podman run command, Compose file or Kubernetes pod spec found"
fi

if [[ -n "$RUN_FILES" ]]; then
  run_out=""; _fin_awk run_out "$RUN_FILES" "$AWK_RUN"
  run_hits="$(printf '%s\n' "$run_out" | sed -n 's/^R //p' | LC_ALL=C sort -u)"
  run_unread="$(printf '%s\n' "$run_out" | sed -n 's/^U //p' | LC_ALL=C sort -u)"
  if [[ -n "$run_hits" ]]; then
    n=$(printf '%s\n' "$run_hits" | wc -l | tr -d ' ')
    record "WARN" "P-603 Container run command" "$n docker or podman run command(s) grant explicit privilege: privileged mode, a container runtime socket (docker.sock, podman.sock, containerd.sock or a directory that holds one, or --use-api-socket), the host network, process or IPC namespace, an explicit root user, SYS_ADMIN, ALL, NET_ADMIN, SYS_PTRACE or SYS_MODULE added, or a security option that switches a default off" "$(printf '%s\n' "$run_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-603 Container run command" "No docker or podman run command grants explicit privilege"
  fi
  if [[ -n "$run_unread" ]]; then
    n=$(printf '%s\n' "$run_unread" | wc -l | tr -d ' ')
    record "WARN" "P-603 Command could not be read" "$n docker or podman run command(s) could not be read confidently (an option this check does not know, a shell expansion before the image or inside an audited option, a wrapper such as sh -c or env, or a global option before run): an unknown option that takes a value can hide every flag after it, so the command is reported and not guessed" "$(printf '%s\n' "$run_unread" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-603 Command could not be read" "Every docker or podman run command was read in full"
  fi
fi

if [[ -n "$YAML_FILES" ]]; then
  yaml_out=""; _fin_awk yaml_out "$YAML_FILES" "$AWK_YAML"
  yaml_c="$(printf '%s\n' "$yaml_out" | sed -n 's/^C //p' | LC_ALL=C sort -u)"
  yaml_k="$(printf '%s\n' "$yaml_out" | sed -n 's/^K //p' | LC_ALL=C sort -u)"
  yaml_u="$(printf '%s\n' "$yaml_out" | sed -n 's/^U //p' | LC_ALL=C sort -u)"
  if [[ -n "$yaml_c" ]]; then
    n=$(printf '%s\n' "$yaml_c" | wc -l | tr -d ' ')
    record "WARN" "P-603 Compose service" "$n Compose setting(s) grant explicit privilege: privileged, a runtime socket mounted, the host network, process or IPC namespace, an explicit root user, SYS_ADMIN, ALL, NET_ADMIN, SYS_PTRACE or SYS_MODULE added, or a security option that switches a default off" "$(printf '%s\n' "$yaml_c" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 && -z "$yaml_u" ]]; then
    record "PASS" "P-603 Compose service" "No Compose service grants explicit privilege"
  fi
  if [[ -n "$yaml_k" ]]; then
    n=$(printf '%s\n' "$yaml_k" | wc -l | tr -d ' ')
    record "WARN" "P-603 Kubernetes pod spec" "$n Kubernetes setting(s) grant explicit privilege: privileged, hostNetwork, hostPID or hostIPC, a hostPath to a container runtime socket or a directory that holds one, runAsUser 0, runAsNonRoot false, allowPrivilegeEscalation true, or SYS_ADMIN, ALL, NET_ADMIN, SYS_PTRACE or SYS_MODULE added" "$(printf '%s\n' "$yaml_k" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 && -z "$yaml_u" ]]; then
    record "PASS" "P-603 Kubernetes pod spec" "No Kubernetes pod spec grants explicit privilege"
  fi
  if [[ -n "$yaml_u" ]]; then
    n=$(printf '%s\n' "$yaml_u" | wc -l | tr -d ' ')
    record "WARN" "P-603 Value could not be read" "$n Compose or Kubernetes flow value(s) ({...} or [...] under securityContext, capabilities, hostPath, volumes, a service or a container list) could not be parsed (unbalanced, nested deeper than 12 levels, or longer than 4096 characters or 200 lines): they are reported and not judged clean, and the Compose and Kubernetes results are withheld" "$(printf '%s\n' "$yaml_u" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-603 Value could not be read" "Every flow value under an audited key was read in full"
  fi
fi

_fin_parse_report "P-603"
