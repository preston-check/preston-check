#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-603
name: Container Privilege
description: Reads docker, podman and nerdctl run commands in shell scripts, Makefiles and CI definitions, Compose files and Kubernetes pod specs, and reports explicit privilege that widens what a container can touch. Privileged mode; a container runtime socket mounted (docker.sock, podman.sock, containerd.sock, or any directory that holds one, after resolving repeated slashes, dot and dot-dot; the -v form, the --mount form with its case-insensitive keys and the src alias, Compose long syntax and a Kubernetes hostPath; and docker's --use-api-socket); the host network, process or IPC namespace; an explicit root user (a plain decimal non-zero uid is the only form read as non-root, and a user name is never reported because the image decides what it means); added capabilities that amount to control of the host (SYS_ADMIN, ALL, NET_ADMIN, SYS_PTRACE, SYS_MODULE); and security options that switch the defaults off (seccomp or apparmor unconfined, no-new-privileges false, --read-only=false, allowPrivilegeEscalation true). A docker run command line is read with a closed option table taken from the Docker CLI: an option the table does not know, a shell expansion or glob before the image, a wrapper such as sh -c, env or xargs, or a global option before the subcommand makes the command unreadable, and it is reported as unreadable instead of guessed, because an unknown option that takes a value decides where the image name is and can hide every flag after it. Attached short-flag values are read as docker reads them (-u=0 and -v=SRC:DST lose one leading equals sign), a mount source that starts with an expansion of the project or home directory is judged by what follows the expansion, YAML anchors, tags and comments are stripped from values and from keys, and flow collections ({...} and [...]) are parsed, including one that starts on the line after its key, and a list item written as a dash alone (or a dash with only a comment, an anchor or a tag) takes the next deeper line as its content; the text of a block scalar (| or >) under an audited key or in an audited list is judged line by line; an alias (*name) is judged as the anchored plain value, one-line flow collection or block sequence it stands for, and a merge key (<<) brings in settings that are judged where they are written; a value that cannot be parsed, or an alias that cannot be resolved, under an audited key is reported as unreadable, never judged clean, and so are a merge key inside a volume item, an alias to a mapping where a list item is read, and a name that is anchored more than once in a file; a file may expand at most 300 aliases, and an anchor named inside itself is a cycle, both reported as unreadable. A command line is accounted for per command: every command that names a runtime with run or create, or carries a flag that widens a container (--privileged, --cap-add, --security-opt, --use-api-socket, a host namespace, a runtime socket mounted), must be judged on its own, whether or not its runtime is a name this check recognises; a command continued over lines with a backslash is read as one, and one that runs past 200 lines or is still open at the end of the file is counted as not judged. The audited YAML keys, the runtimes and those flags are lists defined once at the top of the check. A missing hardening flag (--read-only, --cap-drop, --user) is not reported: the image or the runtime may supply it and a file cannot show that.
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

# Stated limits. Each is reported (an unreadable value, a command that could not be read, or a candidate not judged) and none is
# judged clean, because judging it would need a model of the language around it that this check does not carry:
#   YAML     an alias is resolved only to an inline value, a one-line flow collection or a block sequence of plain items; an alias to
#            a mapping where a list item is read, a merge key (<<) inside a volume item, a name anchored more than once in a file
#            (anchors are counted on every line, in any position) and an explicit key (? key) are reported. A flow collection that
#            is the content of a bare dash on the line above it is read as that list item, and a --- line ends a document. A dash
#            alone (or with only a comment, an anchor or a tag) owns the next deeper line; if that line is a mapping key it is read
#            as a mapping, not as a scalar. A file may expand at most 300 aliases (the rest is reported once), and an anchor named
#            inside itself ends the expansion; depth is capped at 8.
#   shell    a command substitution or expansion before the image, a wrapper (sh -c, env, xargs), a global option before the
#            subcommand, and a runtime that is a variable (it is a candidate only through the flags it carries, and is reported
#            as not judged, never read). A word after the image name is an argument of the container, not an option.
#   quoting  a quoted command word or flag is read as the shell reads it; quoted free text (it holds white space) is not a command.
#   lines    a command continued with a backslash is joined and read as one, up to 200 lines; a longer one, or one still open at the
#            end of a file, is cut there and counted as not judged. The file selector and the awk prefilter share one flag pattern.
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

# The audited container settings, defined once. The file selector, the awk that judges them and its loose candidate accounting
# (every line that names one is judged or reported as not judged) all read these lists, so a key added here is selected,
# counted and judged everywhere at once. The short keys are common words and count only where they are written as keys. The
# runtimes are the commands whose run and create subcommands are read, and the run flags are the options that widen a container,
# which make a command a candidate even when its runtime is a variable this check cannot name.
CT_SCALAR_KEYS="privileged network_mode pid ipc hostNetwork hostPID hostIPC use_api_socket user runAsUser runAsNonRoot allowPrivilegeEscalation"
CT_LIST_KEYS="cap_add security_opt volumes add"
CT_CONTEXT_KEYS="capabilities securityContext hostPath"
CT_SOCKET_WORDS="docker.sock podman.sock containerd.sock"
CT_SHORT_KEYS="user pid ipc volumes add"
CT_RUNTIMES="docker podman nerdctl"
CT_RUN_FLAGS="privileged cap-add security-opt use-api-socket pid ipc net network userns uts volume mount user read-only"
export CT_SCALAR_KEYS CT_LIST_KEYS CT_CONTEXT_KEYS CT_SOCKET_WORDS CT_SHORT_KEYS CT_RUNTIMES CT_RUN_FLAGS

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
# audit() reports through rec(). Run dry (wide), it only says whether the option would be reported or cannot be judged, which
# is how a command whose runtime this check cannot name is told apart from one that carries nothing that widens a container.
function rec(loc) { if (DRY) AUDR = 1; else print "R " loc }
function wide(nm, val, hasv,   r) { DRY = 1; AUDR = 0; r = audit(nm, val, hasv, ""); DRY = 0; return (AUDR || r) }
function audit(nm, val, hasv, loc,   u, a, na, i, k, v, w, src, typ, ks, q) {
  if (!auditedopt(nm)) return 0
  if (nm == "privileged" || nm == "read-only" || nm == "use-api-socket") {
    if (dyn(val)) return 1
    if (nm == "read-only") { if (hasv && isfalse(val)) rec(loc); return 0 }
    if (!hasv || istruth(val)) rec(loc)
    return 0
  }
  if (nm == "volume") {
    if (index(val, ":") == 0) return 0
    src = val; sub(/:.*$/, "", src)
    if (dyn(src)) { q = expchk(src); if (q == 2) rec(loc); return (q == 1) }
    if (sockbad(src)) rec(loc)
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
    if (dyn(src)) { q = expchk(src); if (q == 2 && typ == "bind") rec(loc); return (q == 1) }
    if (typ == "bind" && sockbad(src)) rec(loc)
    return 0
  }
  if (dyn(val)) return 1
  if (nm == "network" || nm == "net" || nm == "pid" || nm == "ipc") { if (val == "host") rec(loc); return 0 }
  if (nm == "user") { u = val; sub(/:.*$/, "", u); if (u == "root" || u ~ /^\+?0+$/) rec(loc); return 0 }
  if (nm == "cap-add") {
    na = split(val, a, ",")
    for (i = 1; i <= na; i++) { w = toupper(a[i]); sub(/^CAP_/, "", w); if (w == "SYS_ADMIN" || w == "ALL" || w == "NET_ADMIN" || w == "SYS_PTRACE" || w == "SYS_MODULE") rec(loc) }
    return 0
  }
  if (nm == "security-opt") {
    w = tolower(val)
    if (w ~ /^(seccomp|apparmor)[=:]unconfined$/ || w ~ /^no-new-privileges[=:](false|0)$/ || w ~ /^label[=:]disable$/ || w ~ /^systempaths[=:]unconfined$/) rec(loc)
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
# Accounting. A command is a candidate when it names a runtime with run or create, or carries a flag that widens a container
# (--privileged, --cap-add, --security-opt, --use-api-socket, a host namespace, a runtime socket mounted with -v, --volume or
# --mount), whether or not the runtime is a name this check recognises (a variable such as $RT is not). Each candidate command
# is a segment between separators and must be judged on its own: one judged docker run on a line must not excuse another
# command on it. M counts a candidate line; N reports one on which a candidate command was not judged, was dismissed on purpose
# (echo, printf, ...) or was not parsed at all.
function scan(s, cut,   ls, candl, g, ncand, unj, ok) {
  ls = tolower(s)
  candl = (ls ~ RUNRE || (ls ~ RTRE && ls ~ /--privileged/))
  anyj = 0; shortcut = 0; nseg = 0
  scan1(s)
  ncand = 0; unj = 0
  for (g = 1; g <= nseg; g++) if (SCAND[g]) { ncand++; if (!SJ[g]) unj++ }
  if (candl || ncand > 0) {
    print "M " locof(0)
    ok = (shortcut || (ncand > 0 ? (unj == 0) : anyj))
    if (cut) ok = 0
    if (!ok) print "N " locof(0)
  }
}
function hasrt(w,   i, lw) { lw = tolower(w); for (i = 1; i <= nrt; i++) if (index(lw, RTN[i]) > 0) return 1; return 0 }
# A word that stands for a runtime: the name itself, a path ending in it, or a variable expansion that holds it ($DOCKER).
function rtish(w,   lw) {
  if (isrt(w)) return 1
  lw = w; sub(/^[`(]+/, "", lw)
  return (substr(lw, 1, 1) == "$" && hasrt(lw))
}
function isrt(w,   i, n) {
  for (i = 1; i <= nrt; i++) {
    if (w == RTN[i]) return 1
    n = length(RTN[i]) + 1
    if (length(w) > n && substr(w, length(w) - n + 1) == "/" RTN[i]) return 1
  }
  return 0
}
function dflag(w, k,   lw, nm, v, hasv, rest, p, ch, nx) {
  lw = tolower(w)
  if (lw ~ /^--(privileged|cap-add|security-opt|use-api-socket)(=|$)/) return 1
  if (lw ~ /^--(pid|ipc|net|network|userns|uts)=host$/) return 1
  if (lw ~ /^--(pid|ipc|net|network|userns|uts)$/ && k < nt && !TS[k + 1] && T[k + 1] == "host") return 1
  if (lw ~ /^(-v|--volume=|--mount=).*(docker|podman|containerd)\.sock/) return 1
  if (k > 1 && !TS[k - 1] && (T[k - 1] == "-v" || T[k - 1] == "--volume" || T[k - 1] == "--mount") && lw ~ /(docker|podman|containerd)\.sock/) return 1
  # Any other option the audit judges (--user, -u, --read-only, -v and --volume sources, --mount), with its value read exactly as
  # parseopts reads it: attached, after =, or the next word.
  nx = (k < nt && !TS[k + 1]) ? T[k + 1] : ""
  if (substr(w, 1, 2) == "--") {
    nm = substr(w, 3); hasv = (index(nm, "=") > 0); v = ""
    if (hasv) { v = nm; sub(/^[^=]*=/, "", v); sub(/=.*$/, "", nm) }
    else if (index(VALOPT, " --" nm " ") > 0) { v = nx; hasv = 1 }
    if (auditedopt(nm)) return ((hasv || index(BOOLOPT, " --" nm " ") > 0) ? wide(nm, v, hasv) : 0)
    # A flag the list names that the audit does not model, and that is not a namespace option (judged by its value above), is a
    # candidate by its presence: the list decides what makes a command a candidate, so a flag added there is counted at once.
    if ((nm in FLSET) && index(" pid ipc net network userns uts ", " " nm " ") == 0) return 1
    return 0
  }
  if (substr(w, 1, 1) == "-" && length(w) > 1) {
    rest = substr(w, 2)
    for (p = 1; p <= length(rest); p++) {
      ch = substr(rest, p, 1)
      if (index("ditPq", ch) > 0) continue
      if (index("uv", ch) > 0) {
        v = substr(rest, p + 1)
        if (substr(v, 1, 1) == "=") v = substr(v, 2)
        else if (v == "") v = nx
        return wide(ch == "u" ? "user" : "volume", v, 1)
      }
      break
    }
  }
  return 0
}
function segmentise(   k, g, w, f, dis, j) {
  g = 1
  for (k = 1; k <= nt; k++) { SG[k] = g; if (TS[k]) g++ }
  nseg = g
  for (g = 1; g <= nseg; g++) { SCAND[g] = 0; SJ[g] = 0; SADJ[g] = 0; SRT[g] = 0; SRN[g] = 0; SDF[g] = 0; SFT[g] = 0 }
  for (k = 1; k <= nt; k++) {
    if (TS[k]) continue
    g = SG[k]; w = T[k]
    if (!SFT[g]) SFT[g] = k
    if (rtish(w)) {
      SRT[g] = 1
      j = k + 1
      if (j <= nt && !TS[j] && T[j] == "container") j++
      if (j <= nt && !TS[j] && (T[j] == "run" || T[j] == "create")) SADJ[g] = 1
    }
    if (w == "run" || w == "create") SRN[g] = 1
    if (!(TQ[k] && (index(w, " ") > 0 || index(w, "\t") > 0)) && dflag(w, k)) SDF[g] = 1
  }
  # A runtime directly followed by run or create is a candidate; so is a command with a flag that widens a container when it
  # also has a run or create word or names a runtime (a flag alone, as in a help text, is not a command).
  for (g = 1; g <= nseg; g++) {
    if (!SFT[g]) continue
    f = T[SFT[g]]; if (length(f) > 1) sub(/^[@+-]+/, "", f)
    dis = (f == "echo" || f == "printf" || f == "cat" || f == "grep" || f == "man" || f == "type" || f == "which" || f == "alias" || f == "help" || f == "read")
    SCAND[g] = (!dis && (SADJ[g] || (SDF[g] && (SRN[g] || SRT[g]))))
  }
}
function scan1(s,   i, j, k, cs, w, pc, loc) {
  if (s !~ RTRE && s !~ FLAGRE) return
  if (s ~ SUBRE) { anyj = 1; shortcut = 1; print "U " locof(0); return }
  tokenise(s)
  segmentise()
  cs = 1; i = 1
  while (i <= nt) {
    if (TS[i]) { cs = i + 1; i++; continue }
    w = T[i]; if (i == cs && length(w) > 1) sub(/^[@+-]+/, "", w)
    loc = locof(TP[i])
    if (isrt(w)) {
      j = i + 1
      if (j <= nt && !TS[j] && T[j] == "container") j++
      if (j <= nt && !TS[j] && (T[j] == "run" || T[j] == "create")) {
        SJ[SG[i]] = 1; anyj = 1
        pc = precheck(cs, i)
        if (pc == 2) { i = j + 1; continue }
        if (pc == 1) { print "U " loc; i = j + 1; continue }
        i = parseopts(j + 1, loc); continue
      }
      if (i + 1 <= nt && !TS[i + 1] && substr(T[i + 1], 1, 1) == "-") {
        for (k = i + 1; k <= nt && !TS[k]; k++) if (T[k] == "run" || T[k] == "create") { SJ[SG[i]] = 1; anyj = 1; print "U " loc; break }
      }
    }
    if (TQ[i] && T[i] ~ QRE) { SJ[SG[i]] = 1; anyj = 1; if (precheck(cs, i) != 2) print "U " loc }
    i++
  }
}
BEGIN {
  SQ = "\047"; DQ = "\042"
  # The runtimes come from CT_RUNTIMES, the one list; a missing list is a failed parse.
  nrt = split(ENVIRON["CT_RUNTIMES"], RTN, " ")
  nfl = split(ENVIRON["CT_RUN_FLAGS"], FLN, " ")
  if (nrt < 1 || nfl < 1) { BAD = 1; exit 2 }
  for (i = 1; i <= nfl; i++) { FLRE = FLRE (FLRE == "" ? "" : "|") FLN[i]; FLSET[FLN[i]] = 1 }
  for (i = 1; i <= nrt; i++) RTRE = RTRE (RTRE == "" ? "" : "|") RTN[i]
  RUNRE = "(" RTRE ")[ \t]+(container[ \t]+)?(run|create)([ \t]|$)"
  QRE = "(" RTRE ")[ \t]+(container[ \t]+)?(run|create)"
  SUBRE = "(\\$\\(|`)[ \t]*(sudo[ \t]+)?(" RTRE ")[ \t]+(container[ \t]+)?(run|create)"
  # The widening flags are one pattern, built in the shell and shared with the file selector: an optional quote, then a long flag
  # from the list or a short option cluster that ends in u or v.
  if (ENVIRON["CT_FLAG_ERE"] == "") { BAD = 1; exit 2 }
  FLAGRE = "--(" FLRE ")|(^|[ \t])" ENVIRON["CT_FLAG_ERE"] "|(docker|podman|containerd)\\.sock"
  VALOPT = " --add-host --annotation --attach --blkio-weight --blkio-weight-device --cap-add --cap-drop --cgroup-parent --cgroupns --cidfile --cpu-count --cpu-percent --cpu-period --cpu-quota --cpu-rt-period --cpu-rt-runtime --cpu-shares --cpus --cpuset-cpus --cpuset-mems --detach-keys --device --device-cgroup-rule --device-read-bps --device-read-iops --device-write-bps --device-write-iops --dns --dns-option --dns-search --domainname --entrypoint --env --env-file --expose --gpus --group-add --health-cmd --health-interval --health-retries --health-start-interval --health-start-period --health-timeout --hostname --io-maxbandwidth --io-maxiops --ip --ip6 --ipc --isolation --kernel-memory --label --label-file --link --link-local-ip --log-driver --log-opt --mac-address --memory --memory-reservation --memory-swap --memory-swappiness --mount --name --net --net-alias --network --network-alias --oom-score-adj --pid --pids-limit --platform --publish --pull --restart --runtime --security-opt --shm-size --stop-signal --stop-timeout --storage-opt --sysctl --tmpfs --ulimit --umask --user --userns --uts --volume --volume-driver --volumes-from --workdir "
  BOOLOPT = " --detach --disable-content-trust --help --init --interactive --no-healthcheck --oom-kill-disable --privileged --publish-all --quiet --read-only --rm --sig-proxy --tty --use-api-socket "
  nt = 0
}
FNR == 1 { if (acc != "") scan(acc, 1); acc = ""; npl = 0 }
{
  line = $0; sub(/\r$/, "", line)
  st = line; sub(/^[ \t]+/, "", st)
  if (substr(st, 1, 1) == "#") next
  if (acc == "" && st == "") next
  if (acc == "") { npl = 0; accf = FILENAME }
  npl++; PLO[npl] = length(acc); PLN[npl] = FNR
  # A command continued over lines is read as one. One that runs past 200 lines, or that is still open at the end of the file, is
  # cut where it stops and counted as not judged: what comes after the cut could be anything.
  if (line ~ /\\$/) {
    t = line; sub(/\\$/, " ", t); acc = acc t
    if (npl >= 200) { scan(acc, 1); acc = ""; npl = 0 }
    next
  }
  scan(acc line); acc = ""; npl = 0
}
END { if (BAD) exit 2; if (acc != "") scan(acc, 1) }
'

# Compose and Kubernetes: a line-based reader with an indentation stack. Explicit privilege is reported where it is
# written, so a block mapping behind an anchor is not expanded where a merge key (<<: *profile) brings it in: a weak line in
# an anchor is still a weak line, reported at the anchor. (A service that merges a weak anchor and then overrides it locally
# is reported at the anchor; the override is not followed.) An alias that stands where a value is read (privileged: *p,
# cap_add: *caps) is different: the weak value exists only at the anchor, so it is resolved when the anchor is a plain value,
# a one-line flow collection or a block sequence of plain items, and reported as unreadable otherwise.
# Output: C file:line (Compose-style key), K file:line (Kubernetes-style key), U (a value that could not be read).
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
  else { sub(/(^|[ \t]+)#.*$/, "", v); sub(/[ \t]+$/, "", v); if (TOL) sub(/[ \t]*,$/, "", v) }
  return v
}
function yt(v,   w) { w = tolower(v); return (w == "true" || w == "yes" || w == "on") }
function yf(v,   w) { w = tolower(v); return (w == "false" || w == "no" || w == "off") }
function capbad(v,   w) { w = toupper(v); sub(/^CAP_/, "", w); return (w == "SYS_ADMIN" || w == "ALL" || w == "NET_ADMIN" || w == "SYS_PTRACE" || w == "SYS_MODULE") }
function secbad(v,   w) { w = tolower(v); return (w ~ /^(seccomp|apparmor)[=:]unconfined$/ || w ~ /^no-new-privileges[=:](false|0)$/ || w ~ /^label[=:]disable$/ || w ~ /^systempaths[=:]unconfined$/) }
function rootish(v,   u) { u = v; sub(/:.*$/, "", u); return (u == "root" || u ~ /^\+?0+$/) }
function parent(n,   m) { for (m = n - 1; m >= 0; m--) if (m in K) return K[m]; return "" }
# The indentation of the nearest key above column n (-1 if none); with item set, a key at column n itself counts, because a
# sequence may sit at the same indentation as the key that owns it.
function pidx(n, item,   m) { for (m = n - (item ? 0 : 1); m >= 0; m--) if (m in K) return m; return -1 }
# Anchors and aliases. An anchor on a plain value or a one-line flow collection is remembered (ANK "v", text in ANT); an
# anchored block sequence of plain items is remembered as a list (ANK "s"); anything else (a block mapping, a block scalar,
# a flow collection that spans lines, a sequence of non-plain items) is ANK "x" and cannot be resolved. A block mapping
# anchor needs no resolution: every audited key inside it is judged where it is written, and a merge key (<<: *base) only
# brings those settings in. An alias that cannot be resolved where a value is read is reported as unreadable (U).
function isalias(v) { return (length(v) > 1 && substr(v, 1, 1) == "*" && v !~ /[ \t,{}]/ && index(v, "[") == 0 && index(v, "]") == 0) }
function vprops(v,   t, p) {
  VAN = ""; sub(/^[ \t]+/, "", v)
  while (v ~ /^[&!]/) {
    p = v; sub(/[ \t].*$/, "", p)
    if (p ~ /^&/) VAN = substr(p, 2)
    t = v; sub(/^[&!][^ \t]*[ \t]*/, "", t)
    if (t == v) break
    v = t
  }
  return v
}
function aliasres(nm) {
  ARES = ""
  if (nm in ANDUP) return 0
  if (ANK[nm] == "v") { ARES = ANT[nm]; return 1 }
  if (ANK[nm] == "s") { ARES = "[" ANT[nm] "]"; return 1 }
  return 0
}
function dealias(v, loc) {
  if (!isalias(v)) return v
  if (aliasres(substr(v, 2))) return ARES
  print "U " loc
  return ALIASBAD
}
function anchorset(nm, kind, text) { ANK[nm] = kind; ANT[nm] = text }
# Anchors are recorded where the reader understands them (a plain value, a one-line flow collection, a block sequence) and
# nowhere else (a flow scalar, a key, a value on its own line). A name that is anchored a second time, in any form, would leave
# the first value standing for an alias that now means the second, so every & anchor on every line is counted here and a name
# seen twice in a file is unresolvable: an alias to it is reported as unreadable, never resolved.
function noteanchors(s,   p, c, nm, rest) {
  rest = s
  while ((p = index(rest, "&")) > 0) {
    c = (p == 1) ? " " : substr(rest, p - 1, 1)
    rest = substr(rest, p + 1)
    if (index(" \t,[{:", c) == 0) continue
    nm = rest; sub(/[^A-Za-z0-9_.-].*$/, "", nm)
    if (nm == "") continue
    if (nm in ANSEEN) ANDUP[nm] = 1
    ANSEEN[nm] = 1
  }
}
function isscalarkey(kk) { return (index(SK, " " kk " ") > 0) }
function scalarkv(kk, rv, loc) {
  rv = dealias(rv, loc); if (rv == ALIASBAD) return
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
  rv = dealias(rv, loc); if (rv == ALIASBAD) return
  x = rv; sub(/^\[/, "", x); sub(/\][ \t]*$/, "", x)
  na = split(x, a, ",")
  for (i = 1; i <= na; i++) {
    x = unq(a[i])
    if (isalias(x)) { x = dealias(x, loc); if (x == ALIASBAD) continue; if (x ~ /^[\[{]/) { print "U " loc; continue } }
    if (kind == "cap" && capbad(x)) emit("", loc)
    if (kind == "sec" && secbad(x)) emit("", loc)
  }
}
# Flow collections ({...} and [...]) are the same data as block ones. They are read by an iterative parser with an
# explicit stack: depth is capped at 12, a value at 4096 characters and a multi-line value at 200 lines, and a value it
# cannot parse, under any key, is reported as unreadable (U) and never judged clean. Keys under environment, labels,
# command and the like are data, not settings: their contents are read for structure and are not judged.
function noaudit(k) { return (k == "environment" || k == "env" || k == "labels" || k == "annotations" || k == "command" || k == "args" || k == "entrypoint" || k == "healthcheck" || k == "extra_hosts" || k == "sysctls") }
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
  if (isalias(v)) { v = dealias(v, loc); if (v == ALIASBAD) return }
  if (FVI[d]) { if (k == "type") FVT[d] = v; else if (k == "source" || k == "src") FVS[d] = v }
  if (isscalarkey(k)) { scalarkv(k, v, loc); return }
  if (k == "cap_add" || (k == "add" && FC[d - 1] == "capabilities")) { inlinelist(v, "cap", loc); return }
  if (k == "security_opt") { inlinelist(v, "sec", loc); return }
  if (k == "path" && FC[d] == "hostPath") { if (sockbad(v)) emit("K", loc); return }
  if ((k == "apiVersion" || k == "kind") && d == 1 && FC[1] == "") k8s = 1
}
function flowitem(cx, v, d, loc,   x, a, na, i, nm) {
  if (FN[d]) return
  if (isalias(v)) {
    nm = substr(v, 2)
    # Depth is capped, and so is the number of aliases one file may expand: nested aliases that each list several aliases grow
    # exponentially with depth alone. An anchor that is being expanded and is named inside itself is a cycle and ends at once.
    if (AD >= 8 || (nm in INP)) { print "U " loc; return }
    if (AXB <= 0) { if (!AXU) { print "U " loc; AXU = 1 }; return }
    AXB--
    v = dealias(v, loc); if (v == ALIASBAD) return
    if (v ~ /^\{/) { print "U " loc; return }
    if (v ~ /^\[/) { x = v; sub(/^\[/, "", x); sub(/\][ \t]*$/, "", x); na = split(x, a, ","); AD++; INP[nm] = 1; for (i = 1; i <= na; i++) flowitem(cx, unq(a[i]), d, loc); delete INP[nm]; AD--; return }
  }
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
      if (cx == "services" && FIND0 && (d == 1 || (d == 2 && FC[1] == ""))) sawsvc = 1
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
# A comment is removed from each physical line before the lines of a multi-line flow value are joined, because after the
# join a "#" would swallow everything after it. FQS is the quote state carried from line to line (1 single, 2 double);
# FPV is the last significant character, which decides whether a quote starts a scalar or is text inside a plain one.
# A "#" is a comment only outside quotes and at the start of the line or after a space or tab.
function stripc(s,   i, n, c, nx, out) {
  n = length(s); out = ""
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (FQS == 2) {
      out = out c
      if (c == "\\") { i++; out = out substr(s, i, 1) }
      else if (c == DQ) { FQS = 0; FPV = c }
      continue
    }
    if (FQS == 1) {
      out = out c
      if (c == SQ) { if (substr(s, i + 1, 1) == SQ) { i++; out = out SQ } else { FQS = 0; FPV = c } }
      continue
    }
    if (c == "#" && (i == 1 || substr(s, i - 1, 1) == " " || substr(s, i - 1, 1) == "\t")) break
    if ((c == DQ || c == SQ) && (FPV == "" || index("[{,:]}", FPV) > 0)) { FQS = (c == DQ) ? 2 : 1; out = out c; continue }
    if ((c == "&" || c == "!") && (FPV == "" || index("[{,:", FPV) > 0)) {
      while (i <= n && substr(s, i, 1) != " " && substr(s, i, 1) != "\t") { out = out substr(s, i, 1); i++ }
      i--; FPV = ","; continue
    }
    out = out c
    if (c == ":") { nx = substr(s, i + 1, 1); FPV = (nx == "" || nx == " " || nx == "\t" || FPV == DQ || FPV == SQ) ? ":" : "x" }
    else if (c != " " && c != "\t") FPV = c
  }
  sub(/[ \t]+$/, "", out)
  return out
}
# A block scalar header (| or >, with indentation and chomping indicators, an anchor or tag, a comment) ends a line.
function bsind(x) {
  sub(/^[ \t]+/, "", x)
  while (x ~ /^[&!]/) sub(/^[&!][^ \t]*[ \t]*/, "", x)
  return (x ~ /^[|>]([0-9][+-]?|[+-][0-9]?)?([ \t]+#.*)?[ \t]*$/)
}
# The text of a block scalar is a setting when its header sits on an audited key or is an item under cap_add, security_opt
# or volumes, and data everywhere else. Every line of it is judged as the same value written on one line would be (a clipped
# scalar keeps its newline and a stripped one does not, and the file cannot show which the runtime will accept, so both are
# read). bsk says what the scalar is, bsloc is the line its header is on, which is where a finding is reported.
function bskind(kk, n2) {
  if (isscalarkey(kk)) return kk
  if (kk == "cap_add" || (kk == "add" && parent(n2) == "capabilities")) return "cap"
  if (kk == "security_opt") return "sec"
  if (kk == "volumes") return "vol"
  if (kk == "path" && parent(n2) == "hostPath") return "hostpath"
  if (mode == "vol" && kk == "type") return "vtype"
  if (mode == "vol" && (kk == "source" || kk == "src")) return "vsrc"
  return ""
}
function bscollect(st,   x) {
  x = unq(st)
  if (bsk == "") return
  if (isscalarkey(bsk)) { scalarkv(bsk, x, bsloc); return }
  if (bsk == "cap") { if (capbad(x)) emit("", bsloc); return }
  if (bsk == "sec") { if (secbad(x)) emit("", bsloc); return }
  if (bsk == "vol") { sub(/:.*$/, "", x); if (sockbad(x)) emit("", bsloc); return }
  if (bsk == "hostpath") { if (sockbad(x)) emit("K", bsloc); return }
  if (bsk == "vtype") { if (vtype == "") vtype = x; return }
  if (bsk == "vsrc") { if (vsrc == "" || sockbad(x)) { vsrc = x; vloc = bsloc }; return }
}
# Items under a key that holds data (environment, labels, command, ...) are not settings, wherever they are indented.
function indata(n,   m) {
  for (m = n; m >= 0; m--) if ((m in K) && noaudit(K[m])) return 1
  return 0
}
# A flow value that cannot be parsed is always reported (U). A value that needs more text is buffered for at most 200
# lines, 4096 characters and, across a file, 20000 lines; when it fails, the lines it had buffered are read again as block
# YAML (fqs is the first of them), so a setting after a malformed value is still found.
function flowstart(raw, ck, loc, asitem, par0,   r, t) {
  FQS = 0; FPV = ""
  t = stripc(raw)
  r = flowparse(t, ck, loc, asitem, par0)
  if (r == 0) return
  if (r == 1 || fbud <= 0) { TOL = 1; print "U " loc; return }
  fmode = 1; fbuf = t; fck = ck; floc = loc; fitem = asitem; fpar = par0; fn = 1; fqs = curq + 1
}
BEGIN {
  SQ = "\047"; DQ = "\042"; ALIASBAD = "\001"; qh = 1; qt = 0; qlo = 1; bsi = -1; bsk = ""; lkn = -1; lkv = 0; fbud = 20000; TOL = 0
  aopen = ""; bare = -1; anscan = 0; AD = 0; AXB = 300; AXU = 0
  # The audited keys come from the CT_* lists in the shell, which are the one definition; a missing list is a failed parse.
  if (ENVIRON["CT_SCALAR_KEYS"] == "" || ENVIRON["CT_LIST_KEYS"] == "" || ENVIRON["CT_CONTEXT_KEYS"] == "" || ENVIRON["CT_SOCKET_WORDS"] == "" || ENVIRON["CT_SHORT_KEYS"] == "") { BAD = 1; exit 2 }
  SK = " " ENVIRON["CT_SCALAR_KEYS"] " "
  ns = split(ENVIRON["CT_SHORT_KEYS"], SHW, " ")
  for (i = 1; i <= ns; i++) { SHORT[SHW[i]] = 1; SHRE = SHRE (SHRE == "" ? "" : "|") tolower(SHW[i]) }
  nl = split(ENVIRON["CT_SCALAR_KEYS"] " " ENVIRON["CT_LIST_KEYS"] " " ENVIRON["CT_CONTEXT_KEYS"] " " ENVIRON["CT_SOCKET_WORDS"], LW, " ")
  for (i = 1; i <= nl; i++) { if (LW[i] in SHORT) continue; w = tolower(LW[i]); gsub(/\./, "\\.", w); LOOSE = LOOSE (LOOSE == "" ? "" : "|") w }
  KEYCAND = "^[ \t]*(-[ \t]+)*([&!][^ \t]*[ \t]+)*[\"\047]?(" SHRE ")[\"\047]?[ \t]*:"
  EXPCAND = "^[ \t]*(-[ \t]+)*\\?[ \t]+([&!][^ \t]*[ \t]+)*[\"\047]?(" SHRE ")[\"\047]?[ \t]*(#.*)?$"
  KEYRE = "^(<<|[A-Za-z0-9_.-]+|\"[^\"]*\"|\047[^\047]*\047)[ \t]*:([ \t]|$)"
}
# Lines are fed through a queue so that the lines a failed flow value had buffered can be read again as block YAML.
function drain(   q) {
  while (qh <= qt) {
    q = qh++; curq = q
    step(QL[q], QC[q])
    if (!fmode) while (qlo < qh) { delete QL[qlo]; delete QC[qlo]; qlo++ }
  }
}
function eofflush() {
  drain()
  while (fmode) { fmode = 0; TOL = 1; print "U " floc; qh = fqs; drain() }
}
# Accounting: a line that mentions a keyword this check audits (a loose test, deliberately wider than the rules) is a
# candidate (M); a candidate that no rule judged, and that is not data on purpose, is reported as not judged (N).
function step(raw, loc,   line, st, r, cand) {
  if (curq > anscan) { noteanchors(raw); anscan = curq }
  line = raw; sub(/\r$/, "", line)
  st = line; sub(/^[ \t]+/, "", st)
  if (fmode) {
    if (st == "" || (FQS == 0 && substr(st, 1, 1) == "#")) return
    fbuf = fbuf " " stripc(st); fn++
    r = flowparse(fbuf, fck, floc, fitem, fpar)
    if (r == 2 && fn < 200 && --fbud > 0) return
    fmode = 0
    if (r != 0) { TOL = 1; print "U " floc; qh = fqs }
    return
  }
  if (st == "") return
  if (bsi >= 0) { if (length(line) - length(st) > bsi) { bscollect(st); return }; bsi = -1; bsk = "" }
  if (substr(st, 1, 1) == "#") return
  if (st ~ /^---([ \t]|$)/) { docreset(); return }
  ll = tolower(line)
  cand = (ll ~ LOOSE || ll ~ KEYCAND || ll ~ EXPCAND)
  jd = 0
  blk(line, st, loc)
  if (cand) { print "M " loc; if (!jd) print "N " loc }
}
function docreset(   m) {
  if (mode == "vol") evalvol()
  mode = ""; modeind = -1; pk = ""; bare = -1; lkn = -1; lkv = 0; bsi = -1; bsk = ""; aopen = ""
  for (m in K) delete K[m]
  split("", ANK); split("", ANT)
}
# A dash with nothing after it once node properties (an anchor, a tag) and a comment are removed owns the next deeper line: that line
# is the content of the list item, whether it is a scalar, a flow collection or an alias. A deeper line that is itself a key or a
# nested dash is read as it always was.
function bareitem(x) { x = vprops(x); sub(/^[ \t]*(#.*)?$/, "", x); return (x == "") }
# The value line under a bare dash, as opposed to a key line of a mapping: the comment is removed first (a colon in a comment is
# not a key), and a quoted scalar is a key only when a colon follows its closing quote.
function barecontent(b,   t, sq, sf, c, i, n) {
  sq = FQS; sf = FPV; FQS = 0; FPV = ""; t = stripc(b); FQS = sq; FPV = sf
  if (t == "" || t ~ /^[?:]([ \t]|$)/ || t ~ /^-([ \t]|$)/) return 0
  c = substr(t, 1, 1)
  if (c == DQ || c == SQ) {
    n = length(t)
    for (i = 2; i <= n; i++) {
      if (c == DQ && substr(t, i, 1) == "\\") { i++; continue }
      if (substr(t, i, 1) == c) { if (c == SQ && substr(t, i + 1, 1) == SQ) { i++; continue } break }
    }
    return (substr(t, i + 1) !~ /^[ \t]*:([ \t]|$)/)
  }
  return (t !~ /:([ \t]|$)/)
}
function blk(line, st, loc,   n, item, body, n2, b2, x, kk, rv, raw, m, kb, rl, vv, an, wb) {
  n = length(line) - length(st)
  item = 0; body = st; n2 = n
  wb = bare; bare = -1
  if (body ~ /^-([ \t]|$)/) { item = 1; b2 = body; sub(/^-[ \t]*/, "", b2); n2 = n + (length(body) - length(b2)); body = b2; lkv = 0; if (bareitem(b2)) bare = n }
  # Node properties (an anchor, a tag) or a comment alone on a line below a bare dash leave the dash pending: its value is a
  # later line, and an anchor given this way is not resolved.
  else if (wb >= 0 && n > wb && bareitem(body)) { if (VAN != "") anchorset(VAN, "x", ""); bare = wb; return }
  else if (wb >= 0 && n > wb && (flowtext(body) != "" || barecontent(body))) { item = 1; n = wb; n2 = length(line) - length(st) }
  # A new item ends every key the previous item opened, so a flow collection in it is not read under a key left over from there.
  if (item) for (m in K) if (m + 0 > n) delete K[m]
  if (aopen != "") anchorbody(n, item, body)
  if (item) {
    vv = vprops(body)
    if (VAN != "") { if (vv != "" && vv !~ KEYRE && vv !~ /^[\[{|>*]/) anchorset(VAN, "v", unq(vv)); else if (vv !~ KEYRE) anchorset(VAN, "x", "") }
  }
  if (pk != "") {
    if (n > pind && !item && body !~ /:([ \t]|$)/) { jd = 1; scalarkv(pk, unq(body), ploc); pk = ""; return }
    pk = ""
  }
  if (mode != "" && ((item && n < modeind) || (!item && n <= modeind))) { if (mode == "vol") evalvol(); mode = "" }
  if (item && bsind(body)) {
    jd = 1
    if (mode == "vol") evalvol()
    bsi = n; bsk = (mode == "cap" || mode == "sec" || mode == "vol") ? mode : ""; bsloc = loc
    return
  }
  if ((mode == "cap" || mode == "sec") && item) {
    jd = 1; x = unq(body)
    if (isalias(x)) { x = dealias(x, loc); if (x == ALIASBAD) return; if (x ~ /^\[/) { inlinelist(x, mode, loc); return } }
    if (mode == "cap" && capbad(x)) emit("", loc)
    if (mode == "sec" && secbad(x)) emit("", loc)
    return
  }
  if (item && flowtext(body) != "") {
    jd = 1
    if (mode == "vol") evalvol()
    FIND0 = 0
    m = pidx(n, 1)
    flowstart(flowtext(body), (mode == "vol" ? "volumes" : (m >= 0 ? K[m] : "")), loc, 1, (m >= 0 ? parent(m) : ""))
    return
  }
  if (!item && flowtext(body) != "") {
    # The value of the key above it, on its own line: that key (and its parent) say what the collection is.
    jd = 1
    FIND0 = (n2 == 0)
    m = pidx(n2, 0)
    flowstart(flowtext(body), (m >= 0 ? K[m] : ""), loc, 0, (m >= 0 ? parent(m) : ""))
    return
  }
  if (mode == "vol" && item) {
    jd = 1
    evalvol()
    if (body ~ /^<<[ \t]*:/) { print "U " loc; return }
    if (body !~ /^["\047]?(type|source|src|target|read_only|bind|volume|tmpfs|consistency)["\047]?[ \t]*:([ \t]|$)/ && body !~ /^["\047]?[A-Za-z0-9_.-]+["\047]?[ \t]*:([ \t]|$)/ || body ~ /^[A-Za-z0-9_.-]+:[^ \t]/) {
      x = unq(body)
      if (isalias(x)) {
        x = dealias(x, loc); if (x == ALIASBAD) return
        if (x ~ /^[\[{]/) { FIND0 = 0; flowstart(x, "volumes", loc, (x ~ /^\{/) ? 1 : 0, parent(n)); return }
      }
      sub(/:.*$/, "", x)
      if (sockbad(x)) emit("", loc)
      return
    }
  }
  # A key may carry anchors and tags (&k privileged: true, !!str user: root); they belong to the key node, not to its name.
  kb = body
  while (kb ~ /^[&!][^ \t]*[ \t]+/) sub(/^[&!][^ \t]*[ \t]+/, "", kb)
  if (!match(kb, KEYRE)) {
    # A deeper line continues a plain scalar only when the key above it actually has one, and a line that holds a key
    # (a ": " or a trailing colon) is never a continuation.
    if (item ? indata(n) : (mode == "" && lkv && n > lkn && body !~ /^[?:]([ \t]|$)/ && body !~ /:([ \t]|$)/)) jd = 1
    return
  }
  jd = 1
  rl = RLENGTH
  kk = substr(kb, 1, rl); sub(/[ \t]*:[ \t]?$/, "", kk); gsub(/["\047]/, "", kk)
  raw = substr(kb, rl + 1)
  rv = unq(raw)
  K[n2] = kk
  for (m in K) if (m + 0 > n2) delete K[m]
  lkn = n2
  lkv = (rv != "" && !bsind(raw) && flowtext(raw) == "") ? 1 : 0
  vv = vprops(raw); an = VAN
  if (an != "" && kk != "<<") {
    if (bsind(raw)) anchorset(an, "x", "")
    else if (vv == "" || vv ~ /^#/) { anchorset(an, "x", ""); aopen = an; aind = n2; afirst = -1; akind = "" }
    else if (flowtext(raw) != "") anchorset(an, "v", flowtext(raw))
    else anchorset(an, "v", unq(vv))
  }
  if (bsind(raw)) { bsi = n2; bsk = bskind(kk, n2); bsloc = loc; return }
  if (flowtext(raw) != "") {
    FIND0 = (n2 == 0 || TOL)
    flowstart(flowtext(raw), (kk == "<<" ? "" : kk), loc, 0, parent(n2))
    if (fmode && an != "") anchorset(an, "x", "")
    return
  }
  if (kk == "<<") { if (mode == "vol") print "U " loc; return }
  if (n2 == 0 && kk == "services") sawsvc = 1
  if (n2 == 0 && (kk == "apiVersion" || kk == "kind")) k8s = 1
  if (isscalarkey(kk)) { if (rv == "") { pk = kk; pind = n2; ploc = loc } else scalarkv(kk, rv, loc); return }
  if (kk == "cap_add" || (kk == "add" && parent(n2) == "capabilities")) {
    if (rv == "") { mode = "cap"; modeind = n2 } else inlinelist(rv, "cap", loc)
    return
  }
  if (kk == "security_opt") {
    if (rv == "") { mode = "sec"; modeind = n2 } else inlinelist(rv, "sec", loc)
    return
  }
  if (kk == "volumes" && rv == "") { mode = "vol"; modeind = n2; vtype = ""; vsrc = ""; vloc = ""; return }
  if (kk == "volumes" && isalias(rv)) {
    x = dealias(rv, loc); if (x == ALIASBAD) return
    FIND0 = 0
    if (x ~ /^\[/) flowstart(x, "volumes", loc, 0, parent(n2)); else { sub(/:.*$/, "", x); if (sockbad(x)) emit("", loc) }
    return
  }
  if (mode == "vol" && kk == "type") { vtype = rv; return }
  if (mode == "vol" && (kk == "source" || kk == "src")) { vsrc = rv; vloc = loc; return }
  if (kk == "path" && parent(n2) == "hostPath") { if (sockbad(rv)) emit("K", loc); return }
}
# What an anchored block node holds, read as its lines go by: a sequence of plain items is a list the alias can be resolved to;
# anything else under the anchor is not resolvable.
function anchorbody(n, item, body,   x) {
  if (n <= aind && !(item && n == aind)) { aopen = ""; return }
  if (afirst < 0) { afirst = n; akind = item ? "s" : "m"; if (item) anchorset(aopen, "s", "") }
  if (akind != "s" || !item || n != afirst || ANK[aopen] != "s") return
  x = vprops(body)
  if (x == "" || x ~ /^[\[{|>*-]/ || x ~ KEYRE) { anchorset(aopen, "x", ""); return }
  ANT[aopen] = ANT[aopen] (ANT[aopen] == "" ? "" : ", ") unq(x)
}
FNR == 1 {
  eofflush()
  if (mode == "vol") evalvol()
  for (m in K) delete K[m]
  mode = ""; modeind = -1; k8s = 0; sawsvc = 0; vtype = ""; vsrc = ""; vloc = ""; pk = ""
  bsi = -1; bsk = ""; lkn = -1; lkv = 0; fbud = 20000; TOL = 0; qh = 1; qt = 0; qlo = 1; fmode = 0; aopen = ""
  split("", QL); split("", QC); split("", ANK); split("", ANT); split("", ANSEEN); split("", ANDUP); anscan = 0; bare = -1; AD = 0; AXB = 300; AXU = 0; split("", INP)
}
{ qt++; QL[qt] = $0; QC[qt] = FILENAME ":" FNR; drain() }
END { if (BAD) exit 2; eofflush(); if (mode == "vol") evalvol() }
'

_ct_rt="${CT_RUNTIMES// /|}"; _ct_fl="${CT_RUN_FLAGS// /|}"
[[ -n "$_ct_rt" && -n "$_ct_fl" ]] || _fin_note_fail "$SRC"
# A command is selected by a runtime followed by run or create, or by run or create followed by a flag that widens a container or
# a runtime socket, so a runtime this check cannot name (a variable) is still opened. A word may be quoted ("docker" "run"), and a
# short option may come straight after run (run -v, run -u0, run -itv...).
_ct_rx1="($_ct_rt)[\"']?[^#]*[[:space:]][\"']?(run|create)[\"']?([[:space:]]|\$)"
# The quotes in this pattern are part of the regular expression (an optional quote before the flag), not shell quoting.
# shellcheck disable=SC2089
CT_FLAG_ERE="[\"']?(--($_ct_fl)|-[A-Za-z]*[uv])"
# shellcheck disable=SC2090
export CT_FLAG_ERE
_ct_rx2="(^|[[:space:]])[\"']?(run|create)[\"']?[[:space:]](.*[[:space:]])?$CT_FLAG_ERE"
_ct_rx3="(^|[[:space:]])[\"']?(run|create)[\"']?[[:space:]].*(docker|podman|containerd)\\.sock"
# A command continued over lines can carry run or create on one line and the flag on a later one, so a line that has run or create
# and ends in a backslash selects the file too; the awk pass joins the lines and decides.
_ct_rx4="(^|[[:space:]])[\"']?(run|create)[\"']?([[:space:]].*)?\\\\[[:space:]]*\$"
RUN_FILES="$(_pq_files -i "$_ct_rx1|$_ct_rx2|$_ct_rx3|$_ct_rx4" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" --include='*.mk' | grep -vE '(^|/)Dockerfile[^/]*$' || true)"
_ct_loose=""
for _ct_w in $CT_SCALAR_KEYS $CT_LIST_KEYS $CT_CONTEXT_KEYS $CT_SOCKET_WORDS; do
  case " $CT_SHORT_KEYS " in *" $_ct_w "*) continue ;; esac
  _ct_w="$(printf '%s' "$_ct_w" | sed 's/\./\\./g')"
  _ct_loose="$_ct_loose${_ct_loose:+|}$_ct_w"
done
_ct_short="${CT_SHORT_KEYS// /|}"
[[ -n "$_ct_loose" && -n "$_ct_short" ]] || _fin_note_fail "$SRC"
YAML_FILES="$(_pq_files -i "$_ct_loose|(^|[^[:alnum:]_.-])($_ct_short)[^[:alnum:]_.:-]{0,3}:|\\?[[:space:]]+([&!][^[:space:]]*[[:space:]]+)*[\"']?($_ct_short)[\"']?[[:space:]]*(#.*)?\$" --include='*.yml' --include='*.yaml')"

if [[ -z "$RUN_FILES" && -z "$YAML_FILES" ]]; then
  record "SKIP" "P-603 Container privilege" "No docker or podman run command, Compose file or Kubernetes pod spec found"
fi

run_m=""; run_n=""; yaml_m=""; yaml_n=""
if [[ -n "$RUN_FILES" ]]; then
  run_out=""; _fin_awk run_out "$RUN_FILES" "$AWK_RUN"
  run_m="$(printf '%s\n' "$run_out" | sed -n 's/^M //p' | LC_ALL=C sort -u)"
  run_n="$(printf '%s\n' "$run_out" | sed -n 's/^N //p' | LC_ALL=C sort -u)"
  run_hits="$(printf '%s\n' "$run_out" | sed -n 's/^R //p' | LC_ALL=C sort -u)"
  run_unread="$(printf '%s\n' "$run_out" | sed -n 's/^U //p' | LC_ALL=C sort -u)"
  if [[ -n "$run_hits" ]]; then
    n=$(printf '%s\n' "$run_hits" | wc -l | tr -d ' ')
    record "WARN" "P-603 Container run command" "$n docker or podman run command(s) grant explicit privilege: privileged mode, a container runtime socket (docker.sock, podman.sock, containerd.sock or a directory that holds one, or --use-api-socket), the host network, process or IPC namespace, an explicit root user, SYS_ADMIN, ALL, NET_ADMIN, SYS_PTRACE or SYS_MODULE added, or a security option that switches a default off" "$(printf '%s\n' "$run_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 && -z "$run_n" ]]; then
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
  yaml_m="$(printf '%s\n' "$yaml_out" | sed -n 's/^M //p' | LC_ALL=C sort -u)"
  yaml_n="$(printf '%s\n' "$yaml_out" | sed -n 's/^N //p' | LC_ALL=C sort -u)"
  if [[ -n "$yaml_c" ]]; then
    n=$(printf '%s\n' "$yaml_c" | wc -l | tr -d ' ')
    record "WARN" "P-603 Compose service" "$n Compose setting(s) grant explicit privilege: privileged, a runtime socket mounted, the host network, process or IPC namespace, an explicit root user, SYS_ADMIN, ALL, NET_ADMIN, SYS_PTRACE or SYS_MODULE added, or a security option that switches a default off" "$(printf '%s\n' "$yaml_c" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 && -z "$yaml_u" && -z "$yaml_n" ]]; then
    record "PASS" "P-603 Compose service" "No Compose service grants explicit privilege"
  fi
  if [[ -n "$yaml_k" ]]; then
    n=$(printf '%s\n' "$yaml_k" | wc -l | tr -d ' ')
    record "WARN" "P-603 Kubernetes pod spec" "$n Kubernetes setting(s) grant explicit privilege: privileged, hostNetwork, hostPID or hostIPC, a hostPath to a container runtime socket or a directory that holds one, runAsUser 0, runAsNonRoot false, allowPrivilegeEscalation true, or SYS_ADMIN, ALL, NET_ADMIN, SYS_PTRACE or SYS_MODULE added" "$(printf '%s\n' "$yaml_k" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 && -z "$yaml_u" && -z "$yaml_n" ]]; then
    record "PASS" "P-603 Kubernetes pod spec" "No Kubernetes pod spec grants explicit privilege"
  fi
  if [[ -n "$yaml_u" ]]; then
    n=$(printf '%s\n' "$yaml_u" | wc -l | tr -d ' ')
    record "WARN" "P-603 Value could not be read" "$n Compose or Kubernetes flow value(s) ({...} or [...], under any key) could not be parsed (unbalanced, nested deeper than 12 levels, or longer than 4096 characters, 200 lines or the 20000 lines a file may spend on multi-line values), or an alias (*name) stands where a value is read and its anchor is not a plain value, a one-line flow collection or a block sequence of plain items written earlier in the same file: they are reported and not judged clean, the lines they spanned are read again as block YAML, and the Compose and Kubernetes results are withheld" "$(printf '%s\n' "$yaml_u" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-603 Value could not be read" "Every flow value was read in full"
  fi
fi

acc_m="$(printf '%s\n%s\n' "$run_m" "$yaml_m" | sed '/^$/d' | LC_ALL=C sort -u)"
acc_n="$(printf '%s\n%s\n' "$run_n" "$yaml_n" | sed '/^$/d' | LC_ALL=C sort -u)"
if [[ -n "$acc_n" ]]; then
  n=$(printf '%s\n' "$acc_n" | wc -l | tr -d ' '); m=$(printf '%s\n' "$acc_m" | wc -l | tr -d ' ')
  record "WARN" "P-603 Candidates not judged" "could not judge $n of $m candidate line(s): each names a container runtime with run or create, a flag that widens a container (--privileged, --cap-add, --security-opt, a host namespace), a container runtime socket, or a key this check audits (the list at the top of the check: privileged, security_opt, use_api_socket, user, pid, ipc, volumes, hostPath, securityContext, capabilities, cap_add, hostNetwork, hostPID, hostIPC, network_mode, runAsUser, runAsNonRoot, allowPrivilegeEscalation), and no rule judged it and it is not data on purpose (a comment, a block scalar, a command, environment or label value): a construct this check does not model may carry privilege, so the line is reported and not assumed clean" "$(printf '%s\n' "$acc_n" | _pq_show)"
fi

_fin_parse_report "P-603"
