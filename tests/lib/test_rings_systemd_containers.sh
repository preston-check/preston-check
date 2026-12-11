# shellcheck shell=bash
# shellcheck disable=SC2034  # reference tables: not every row is asserted against yet
###############################################################################
# tests/lib/test_rings_systemd_containers.sh — P-602 (systemd service sandbox) and
# P-603 (container privilege), measured against the Security Rings Cookbook,
# chapter 6, recipes 3 and 4 (written 2026-12-10).
#
# The cookbook's reference unit and its docker run profile are the clean fixtures,
# quoted verbatim, and each is weakened one line at a time: a one-line mutant must
# produce exactly its own finding.
#
# What the consumers actually do was re-run, not taken on trust (2026-12-10, Debian
# stable container, systemd 257.13, `systemd-analyze verify` and `security
# --offline=true --root=...` with drop-ins). RAN:
#   [service] (lower-case section)        "Unknown section 'service'. Ignoring."
#   nonewprivileges=yes                   "Unknown key 'nonewprivileges' in section [Service], ignoring."
#   NoNewPrivileges="yes"                 "Failed to parse NoNewPrivileges="yes", ignoring: Invalid argument"
#   the same for every boolean, ProtectSystem, ProtectHome, ProtectProc, ProcSubset, UMask
#   DynamicUser="yes"                     "Failed to parse DynamicUser="yes": Invalid argument" (the unit will not start)
#   RestrictNamespaces="yes"              "Failed to parse namespace type string, ignoring"
#   SystemCallFilter="@system-service"    "System call "@system-service" is not known, ignoring."
#   User="nobody"                         "Accepting user/group name '"nobody"', which does not match strict ... rules"
#   accepted with quotes: RestrictAddressFamilies, SystemCallArchitectures, CapabilityBoundingSet, AmbientCapabilities
#   NoNewPrivileges=enabled / PrivateTmp=2 / empty value: parse failure, ignored (an empty assignment to a boolean or
#     enum does NOT reset it; SystemCallFilter= empty removes the filter; CapabilityBoundingSet= empty is the empty set;
#     User= empty and User=root both give a root service)
#   NoNewPrivileges=yes # c               "Failed to parse ... ignoring" (a trailing comment invalidates the value)
#   ProtectSystem=Strict, ProtectHome=Read-Only, ProtectProc=Invisible, ProcSubset=PID: rejected (enums are case-sensitive)
#   NoNewPrivileges=YES / Y / t / ON, ProtectHome=Yes: accepted (booleans are not); spaces around = are fine
#   [Install] User=root: "Unknown key 'User' in section [Install], ignoring."; an assignment before any section is ignored
# docker run options were taken from `docker run --help` of Docker 29.9.2; the cookbook's run.sh and compose profile
# were read, not run here (no container was started by this test).
###############################################################################

echo "--- Rings: systemd service sandbox and container privilege tests ---"

RG_CHECKS="$ROOT/checks"
RG_BAD_SD="$ROOT/testdata/rings-systemd-bad"
RG_CLEAN_SD="$ROOT/testdata/rings-systemd-clean"
RG_EMPTY_SD="$ROOT/testdata/rings-systemd-empty"
RG_BAD_CT="$ROOT/testdata/rings-container-bad"
RG_CLEAN_CT="$ROOT/testdata/rings-container-clean"
RG_EMPTY_CT="$ROOT/testdata/rings-container-empty"

rg() { ls "$RG_CHECKS"/"$1"-*.sh | head -1; }

# rg_full <check_file> <dir>: one REC:status|label|detail line per record, then FND:<finding> lines.
rg_full() {
  _HARNESS_FIXTURE="$2" _HARNESS_CHECK="$1" bash --noprofile --norc <<'RGFULL' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf 'REC:%s|%s|%s\n' "$1" "$2" "$3"; [[ -n "${4:-}" ]] && printf '%s\n' "$4" | sed 's/^/FND:/'; return 0; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
RGFULL
}
# rg_has <full_output> <status> <label fragment>: yes or no.
rg_has() { printf '%s\n' "$1" | grep -qE "^REC:$2\|[^|]*$3" && echo yes || echo no; }
# rg_locs <full_output> <status> <label fragment>: "basename:line" of every finding of that record, sorted, one line.
rg_locs() {
  printf '%s\n' "$1" | awk -v st="$2" -v lb="$3" '
    /^REC:/ { on = (index($0, "REC:" st "|") == 1 && index($0, lb) > 0); next }
    /^FND:/ { if (on) { p = substr($0, 5); n = split(p, a, "/"); print a[n] } }' | sort -u | tr '\n' ' ' | sed 's/ $//'
}
rg_tree() { mktemp -d; }
# rg_put <dir> <relative path>: write stdin to the file, creating directories.
rg_put() { mkdir -p "$(dirname "$1/$2")"; cat > "$1/$2"; }
rg_tracked() { # every file under the given fixture dirs is tracked by git (a fixture the repository ignores passes here and fails in CI)
  local d f n=0
  git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo 0; return; }
  for d in "$@"; do
    while IFS= read -r f; do
      git -C "$ROOT" ls-files --error-unmatch "$f" >/dev/null 2>&1 || n=$((n + 1))
    done <<< "$(cd "$ROOT" && find "testdata/${d##*/}" -type f 2>/dev/null)"
  done
  echo "$n"
}

# ---------------------------------------------------------------------------
# Structure: the two shared blocks are byte-identical to P-580's, both checks carry the family metadata.
# ---------------------------------------------------------------------------
rg_block() { sed -n "/# --- $1:begin/,/# --- $1:end/p" "$2"; }
for id in 602 603; do
  assert "P-$id embeds the scan-common block byte-identically to P-580" \
    "$([[ "$(rg_block scan-common "$(rg $id)")" == "$(rg_block scan-common "$(rg 580)")" && -n "$(rg_block scan-common "$(rg $id)")" ]] && echo yes || echo no)" "yes"
  assert "P-$id embeds the fin-parse block byte-identically to P-580's" \
    "$([[ "$(rg_block fin-parse "$(rg $id)")" == "$(rg_block fin-parse "$(rg 580)")" && -n "$(rg_block fin-parse "$(rg $id)")" ]] && echo yes || echo no)" "yes"
  assert "P-$id carries the security-rings and ring4-host tags" \
    "$(grep -cE '^tags: security-rings,ring4-host$' "$(rg $id)" | tr -d ' ')" "1"
  assert "P-$id cites the Security Rings Cookbook in its origin" "$(grep -c '^origin: Security Rings Cookbook' "$(rg $id)" | tr -d ' ')" "1"
  assert "P-$id ends by reporting a failed parse (_fin_parse_report)" "$(grep -c "^_fin_parse_report \"P-$id\"$" "$(rg $id)" | tr -d ' ')" "1"
  # Findings are locations only: every WARN or FAIL record builds its findings argument through _pq_show.
  rg_bad_show="$(grep -nE 'record "(WARN|FAIL)"' "$(rg $id)" | grep -v '_pq_show' || true)"
  assert "P-$id builds every WARN or FAIL findings argument through _pq_show" "${rg_bad_show:-none}" "none"
  rg_interp="$(grep -nE 'awk( -[A-Za-z]+)* "[^"]*\$[{(A-Za-z_]|sed( -[A-Za-z]+)* "[^"]*\$[{(A-Za-z_]' "$(rg $id)" | grep -vE 'awk "\$(AWK_[A-Z_]+|3)"' || true)"
  assert "P-$id interpolates no variable into a sed or awk program except its AWK_* literals" "${rg_interp:-none}" "none"
  rg_nonlit="$(grep -nE '(^|[^A-Za-z_])AWK_[A-Z_]+=' "$(rg $id)" | grep -vE "AWK_[A-Z_]+='" || true)"
  assert "P-$id AWK_* program variables are single-quoted literals" "${rg_nonlit:-none}" "none"
  rg_env="$(grep -nE 'ENVIRON\["(F|FILES|LIST|VF)"\]|[A-Z_]+="\$[a-z_]*(files|list)[a-z_]*"[[:space:]]+(LC_ALL=C[[:space:]]+)?awk' "$(rg $id)" || true)"
  assert "P-$id passes no file list through the environment" "${rg_env:-none}" "none"
  rg_pipeq="$(grep -nE '\|[[:space:]]*(grep|egrep)[[:space:]]+-[a-zA-Z]*q' "$(rg $id)" || true)"
  assert "P-$id has no pipe into grep -q (it fails open under pipefail on large output)" "${rg_pipeq:-none}" "none"
done
assert "every systemd and container fixture file is tracked by git" \
  "$(rg_tracked "$RG_BAD_SD" "$RG_CLEAN_SD" "$RG_EMPTY_SD" "$RG_BAD_CT" "$RG_CLEAN_CT" "$RG_EMPTY_CT")" "0"

# ---------------------------------------------------------------------------
# P-602 fixtures
# ---------------------------------------------------------------------------
SD="$(rg 602)"
sd_bad="$(rg_full "$SD" "$RG_BAD_SD")"
sd_clean="$(rg_full "$SD" "$RG_CLEAN_SD")"
sd_empty="$(rg_full "$SD" "$RG_EMPTY_SD")"
for lb in "Root service without a sandbox" "Sandbox setting turned off" "Drop-in weakens the unit" "Directive systemd ignores"; do
  assert "P-602 bad tree: WARN $lb" "$(rg_has "$sd_bad" WARN "$lb")" "yes"
  assert "P-602 clean tree: PASS $lb" "$(rg_has "$sd_clean" PASS "$lb")" "yes"
done
assert "P-602 clean tree raises no WARN or FAIL (look-alikes, a user unit, a tests/ directory with bad units)" \
  "$(printf '%s\n' "$sd_clean" | grep -cE '^REC:(WARN|FAIL)' | tr -d ' ')" "0"
assert "P-602 empty tree: SKIP" "$(rg_has "$sd_empty" SKIP "Service sandbox")" "yes"
assert "P-602 bad tree: root services are the three without a sandbox" \
  "$(rg_locs "$sd_bad" WARN "Root service")" "root-explicit.service:2 root-open.service:2 user-zero.service:2"
assert "P-602 bad tree: the six explicit weak settings of weak.service, and no other unit" \
  "$(rg_locs "$sd_bad" WARN "Sandbox setting")" "weak.service:4 weak.service:5 weak.service:6 weak.service:7 weak.service:8 weak.service:9"
assert "P-602 bad tree: the drop-in's two weakening lines" "$(rg_locs "$sd_bad" WARN "Drop-in weakens")" "10-weaken.conf:2 10-weaken.conf:3"
assert "P-602 bad tree: the nine lines systemd ignores" \
  "$(rg_locs "$sd_bad" WARN "Directive systemd")" "badvalue.service:4 badvalue.service:5 comment.service:4 enumcase.service:4 lowdirective.service:4 lowsection.service:1 quoted.service:4 quoted.service:5 quoted.service:6"

# ---------------------------------------------------------------------------
# P-602 cases: one unit (and optionally one drop-in) per case, asserted by finding kind.
#   sd_case <ROOT|WEAK|DROPIN|IGNORED> <yes|no> <unit body> [<drop-in body>]
# ---------------------------------------------------------------------------
sd_label() { case "$1" in ROOT) echo "Root service";; WEAK) echo "Sandbox setting";; DROPIN) echo "Drop-in weakens";; IGNORED) echo "Directive systemd";; esac; }
sd_case() {
  local d out
  d="$(rg_tree)"; printf '%s\n' "$3" | rg_put "$d" etc/systemd/system/app.service
  [[ -n "${4:-}" ]] && printf '%s\n' "$4" | rg_put "$d" etc/systemd/system/app.service.d/10-x.conf
  out="$(rg_full "$SD" "$d")"
  assert "P-602 $1 $2: $(printf '%s' "$3" | tr '\n' ' ' | cut -c1-90)${4:+ + drop-in $(printf '%s' "$4" | tr '\n' ' ' | cut -c1-40)}" "$(rg_has "$out" WARN "$(sd_label "$1")")" "$2"
  rm -rf "$d"
}
HARD5=$'NoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\nProtectHome=yes\nPrivateDevices=yes'

# The cookbook's reference unit passes, and a mutant of one directive gives exactly that directive's finding.
sd_unit="$(cat "$RG_CLEAN_SD/etc/systemd/system/app.service")"
d="$(rg_tree)"; printf '%s\n' "$sd_unit" | rg_put "$d" etc/systemd/system/app.service
assert "the cookbook's reference unit raises no WARN or FAIL" "$(rg_full "$SD" "$d" | grep -cE '^REC:(WARN|FAIL)' | tr -d ' ')" "0"
rm -rf "$d"
for dir in NoNewPrivileges PrivateTmp PrivateDevices ProtectKernelTunables ProtectKernelModules ProtectControlGroups RestrictSUIDSGID LockPersonality ProtectSystem ProtectHome; do
  d="$(rg_tree)"; printf '%s\n' "$sd_unit" | sed "s/^$dir=.*/$dir=no/" | rg_put "$d" etc/systemd/system/app.service
  ln_no="$(grep -n "^$dir=no" "$d/etc/systemd/system/app.service" | cut -d: -f1)"
  out="$(rg_full "$SD" "$d")"
  assert "mutant $dir=no: exactly that line is reported as turned off" "$(rg_locs "$out" WARN "Sandbox setting")" "app.service:$ln_no"
  assert "mutant $dir=no: nothing else is reported" "$(printf '%s\n' "$out" | grep -cE '^REC:WARN' | tr -d ' ')" "1"
  rm -rf "$d"
done
# Directives outside the explicit-off list are judged only by the count (a service with 24 left stays quiet). The
# replacement is a valid value that is not hardened: an invalid one would be, correctly, a line systemd ignores.
for pair in ProtectClock=no ProtectHostname=no ProtectKernelLogs=no MemoryDenyWriteExecute=no RestrictRealtime=no RemoveIPC=no RestrictNamespaces=no ProtectProc=default ProcSubset=all UMask=0022; do
  dir="${pair%%=*}"
  d="$(rg_tree)"; printf '%s\n' "$sd_unit" | sed "s/^$dir=.*/$pair/" | rg_put "$d" etc/systemd/system/app.service
  assert "mutant $pair is not reported (not in the explicit-off list, count still met)" "$(rg_full "$SD" "$d" | grep -cE '^REC:WARN' | tr -d ' ')" "0"
  rm -rf "$d"
done

# The count rule: root, and fewer than five sandbox directives in effect.
sd_case ROOT yes $'[Service]\nExecStart=/bin/app\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes'
sd_case ROOT no  $'[Service]\nExecStart=/bin/app\n'"$HARD5"
sd_case ROOT no  $'[Service]\nExecStart=/bin/app\nUser=app'
sd_case ROOT no  $'[Service]\nExecStart=/bin/app\nDynamicUser=yes'
sd_case ROOT yes $'[Service]\nExecStart=/bin/app\nUser=root'
sd_case ROOT yes $'[Service]\nExecStart=/bin/app\nUser=0'
sd_case ROOT yes $'[Service]\nExecStart=/bin/app\nUser=app\n' $'[Service]\nUser='
sd_case ROOT no  $'[Service]\nExecStart=/bin/app\nUser=app\nDynamicUser=no'
sd_case ROOT no  $'[Service]\nUser=app\n[Install]\nUser=root'
sd_case ROOT no  $'[Service]\nExecStart=/bin/app\nUser=app\n[Install]\nUser=root'
sd_case ROOT yes $'[Install]\nUser=app\n[Service]\nExecStart=/bin/app'
sd_case ROOT no  $'[Unit]\nDescription=no service section is a service only by name\n'
sd_case ROOT yes $'[Service]\nExecStart=/bin/app\nCapabilityBoundingSet=\nPrivateTmp=yes\nProtectSystem=strict\nNoNewPrivileges=yes'
sd_case ROOT no  $'[Service]\nExecStart=/bin/app\nCapabilityBoundingSet=\nPrivateTmp=yes\nProtectSystem=strict\nNoNewPrivileges=yes\nProtectHome=yes'
sd_case ROOT yes $'[Service]\nExecStart=/bin/app\nCapabilityBoundingSet=~CAP_SYS_ADMIN\nPrivateTmp=yes\nProtectSystem=strict\nNoNewPrivileges=yes\nProtectHome=yes'

# Precedence: the last scalar wins across the unit and its drop-ins; an empty assignment resets a list only.
sd_case DROPIN yes $'[Service]\nExecStart=/bin/app\nUser=app\n'"$HARD5" $'[Service]\nNoNewPrivileges=no'
sd_case WEAK   no  $'[Service]\nExecStart=/bin/app\nUser=app\n'"$HARD5" $'[Service]\nNoNewPrivileges=no'
sd_case DROPIN yes $'[Service]\nExecStart=/bin/app\nUser=app\nSystemCallFilter=@system-service' $'[Service]\nSystemCallFilter='
sd_case DROPIN no  $'[Service]\nExecStart=/bin/app\nUser=app\nSystemCallFilter=@system-service' $'[Service]\nSystemCallFilter=~@privileged'
sd_case DROPIN no  $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=no' $'[Service]\nNoNewPrivileges=yes'
sd_case WEAK   no  $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=no' $'[Service]\nNoNewPrivileges=yes'
sd_case WEAK   yes $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=yes\nNoNewPrivileges=no'
sd_case WEAK   no  $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=no\nNoNewPrivileges=yes'
sd_case WEAK   no  $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=yes\nNoNewPrivileges=\n'
sd_case DROPIN no  $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=yes' $'[Service]\nNoNewPrivileges='
sd_case DROPIN yes $'[Service]\nExecStart=/bin/app\nUser=app\nProtectSystem=strict' $'[Service]\nProtectSystem=false'
sd_case WEAK   yes $'[Service]\nExecStart=/bin/app\nUser=app\nCapabilityBoundingSet=~CAP_SYS_ADMIN'
sd_case WEAK   no  $'[Service]\nExecStart=/bin/app\nUser=app\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE'
sd_case WEAK   no  $'[Service]\nExecStart=/bin/app\nUser=app\nCapabilityBoundingSet='
sd_case WEAK   no  $'[Service]\nExecStart=/bin/app\nUser=app\nPrivateTmp=no' $'[Service]\nPrivateTmp=yes'
# Only [Service] counts; names are case-sensitive; an assignment before any section is ignored.
sd_case WEAK   no  $'[Unit]\nNoNewPrivileges=no\n[Service]\nExecStart=/bin/app\nUser=app'
sd_case WEAK   no  $'NoNewPrivileges=no\n[Service]\nExecStart=/bin/app\nUser=app'
sd_case WEAK   yes $'[Service]\nExecStart=/bin/app\nUser=app\n[Install]\nWantedBy=x\n[Service]\nNoNewPrivileges=no'
sd_case WEAK   yes $'[Service]\nExecStart=/bin/app\nUser=app\n\tNoNewPrivileges = no'
sd_case WEAK   yes $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=NO'
sd_case WEAK   yes $'[Service]\nExecStart=/bin/app\nUser=app\nPrivateTmp=off'
sd_case WEAK   no  $'[Service]\nExecStart=/bin/app\nUser=app\n# NoNewPrivileges=no\n; PrivateTmp=no'

# The traps: systemd ignores these lines, so the unit does not say what it appears to say.
sd_case IGNORED yes $'[service]\nExecStart=/bin/app\nUser=app'
sd_case IGNORED yes $'[SERVICE]\nExecStart=/bin/app'
sd_case IGNORED no  $'[Unit]\nDescription=x\n[Service]\nExecStart=/bin/app\nUser=app'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nnonewprivileges=yes'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nNONEWPRIVILEGES=yes'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges="yes"'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nPrivateTmp=\'yes\''
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nProtectSystem="strict"'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser="nobody"'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nSystemCallFilter="@system-service"'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nUMask="0077"'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nDynamicUser="yes"'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nRestrictNamespaces="yes"'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=enabled'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nPrivateTmp=2'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nPrivateTmp='
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=yes # keep'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=yes ; keep'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nProtectSystem=Strict'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nProtectHome=Read-Only'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nProtectProc=Invisible'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nProcSubset=PID'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nUMask=0o77'
sd_case IGNORED yes $'[Service]\nExecStart=/bin/app\nUser=app\nRestrictNamespaces=bogus'
# ... and the look-alikes that systemd accepts must stay quiet.
sd_case IGNORED no  $'[Service]\nExecStart=/bin/app\nUser=app\nRestrictAddressFamilies="AF_UNIX"'
sd_case IGNORED no  $'[Service]\nExecStart=/bin/app\nUser=app\nCapabilityBoundingSet="CAP_NET_BIND_SERVICE"'
sd_case IGNORED no  $'[Service]\nExecStart=/bin/app\nUser=app\nSystemCallArchitectures=\'native\''
sd_case IGNORED no  $'[Service]\nExecStart=/bin/app\nUser=app\nAmbientCapabilities="CAP_NET_BIND_SERVICE"'
sd_case IGNORED no  $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=YES\nPrivateTmp=Y\nProtectKernelTunables=t\nLockPersonality=ON\nProtectHome=Yes'
sd_case IGNORED no  $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges = yes\nProtectSystem =strict'
sd_case IGNORED no  $'[Service]\nExecStart=/bin/app\nUser=app\nUMask=077\nRestrictNamespaces=net user\nRestrictNamespaces=~mnt'
sd_case IGNORED no  $'[Service]\nExecStart=/bin/app\nUser=app\nProtectProc=default\nProcSubset=all\nProtectHome=read-only'
sd_case IGNORED no  $'[Service]\nExecStart=/bin/app\nUser=app\nSystemCallFilter=@system-service \\\n  ~@privileged'
sd_case IGNORED no  $'[Service]\nExecStart=/bin/app\nUser=app\n# NoNewPrivileges="yes"'
sd_case IGNORED no  $'[Service]\nExecStart="/bin/app" --flag \'x\'\nUser=app'
# An ignored line has no effect: it neither hardens nor weakens, and the unit stays judged without it.
sd_case ROOT yes $'[Service]\nExecStart=/bin/app\nNoNewPrivileges="yes"\nPrivateTmp="yes"\nProtectSystem="strict"\nProtectHome="yes"\nPrivateDevices="yes"'
sd_case WEAK no  $'[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=yes\nNoNewPrivileges="no"'

# ---------------------------------------------------------------------------
# P-602 robustness
# ---------------------------------------------------------------------------
# A scanned file's name is attacker-controlled: it must neither run anything nor lose the finding.
hn="$(rg_tree)"; hn_mark="$hn/PWNED"
for n in 'x|e;cmd;|.service' 'a b.service' "q'q.service" 'dq"dq.service' '$(touch PWNED).service' '`touch PWNED`.service' '-rf.service' '*.service'; do
  printf '[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=no\n' | rg_put "$hn" "etc/systemd/system/$n"
done
hn_out="$(cd "$hn" && rg_full "$SD" "$hn")"
assert "P-602 hostile unit names: every unit is still reported" "$(printf '%s\n' "$hn_out" | grep -c '^FND:.*\.service:4$' | tr -d ' ')" "8"
assert "P-602 hostile unit names: nothing was executed" "$([[ -e "$hn_mark" || -e "$ROOT/PWNED" ]] && echo yes || echo no)" "no"
rm -rf "$hn"

# A credential on a flagged line never reaches the output: findings are locations, never text.
mk="$(rg_tree)"
printf '[Service]\nExecStart=/bin/app\nUser=app\nEnvironment=API_TOKEN=RGMARK602SECRET\nNoNewPrivileges=no\n' | rg_put "$mk" etc/systemd/system/app.service
mk_out="$(rg_full "$SD" "$mk")"
assert "P-602 the flagged tree still produces its finding (the marker sat beside it)" "$(rg_locs "$mk_out" WARN "Sandbox setting")" "app.service:5"
assert "P-602 a planted credential on a neighbouring line never appears in any output" "$(printf '%s\n' "$mk_out" | grep -c RGMARK602SECRET | tr -d ' ')" "0"
rm -rf "$mk"

# A parser that fails must never read as "nothing found": the shim fails only the unit parser, not the file lister.
real_awk="$(command -v awk)"
shim="$(rg_tree)"
printf '#!/bin/sh\ncase "$*" in *"function rd("*) exit 2;; esac\nexec %s "$@"\n' "$real_awk" > "$shim/awk"; chmod +x "$shim/awk"
for t in "$RG_BAD_SD" "$RG_CLEAN_SD"; do
  fo="$( ( PATH="$shim:$PATH"; export PATH; rg_full "$SD" "$t" ) )"
  assert "P-602 failing parser on $(basename "$t"): a Parser coverage WARN is recorded" "$(rg_has "$fo" WARN "Parser coverage")" "yes"
  assert "P-602 failing parser on $(basename "$t"): no PASS or SKIP is recorded" "$(printf '%s\n' "$fo" | grep -cE '^REC:(PASS|SKIP)' | tr -d ' ')" "0"
done
rm -rf "$shim"

# A file list far over the 128 KiB single-string limit still reports findings (the list goes on stdin, never the environment).
bg="$(rg_tree)"; bgdir="$bg/etc/systemd/system/$(printf 'd%.0s' $(seq 1 120))/$(printf 'e%.0s' $(seq 1 120))"; mkdir -p "$bgdir"
bgi=0; while [[ $bgi -lt 700 ]]; do
  printf '[Service]\nExecStart=/bin/app\nUser=app\nPrivateTmp=yes\n' > "$bgdir/unit-$bgi-$(printf 'x%.0s' $(seq 1 90)).service"; bgi=$((bgi + 1))
done
printf '[Service]\nExecStart=/bin/app\nUser=app\nNoNewPrivileges=no\n' > "$bgdir/aaa-weak.service"
bg_list_bytes="$(find "$bg" -name '*.service' | wc -c | tr -d ' ')"
bg_out="$(rg_full "$SD" "$bg")"
assert "P-602 the big tree's file list is over 128 KiB" "$([[ "$bg_list_bytes" -gt 131072 ]] && echo yes || echo "no: $bg_list_bytes")" "yes"
assert "P-602 a weak unit among 700 long-named units is still reported" "$(rg_locs "$bg_out" WARN "Sandbox setting")" "aaa-weak.service:4"
assert "P-602 the big tree records no parser failure" "$(rg_has "$bg_out" WARN "Parser coverage")" "no"
rm -rf "$bg"

# The same results under a scan root named like a pruned directory.
vr="$(rg_tree)"; mkdir -p "$vr/vendor"; cp -R "$RG_BAD_SD"/. "$vr/vendor/"
assert "P-602 a scan root named vendor gives the same findings as under any other name" \
  "$(rg_full "$SD" "$vr/vendor" | grep -E '^(REC|FND):' | sed "s#$vr/vendor#R#; s#$RG_BAD_SD#R#" | sort | tr '\n' '|' | cksum)" \
  "$(rg_full "$SD" "$RG_BAD_SD" | grep -E '^(REC|FND):' | sed "s#$RG_BAD_SD#R#" | sort | tr '\n' '|' | cksum)"
rm -rf "$vr"

# ---------------------------------------------------------------------------
# P-603 fixtures
# ---------------------------------------------------------------------------
CT="$(rg 603)"
ct_bad="$(rg_full "$CT" "$RG_BAD_CT")"
ct_clean="$(rg_full "$CT" "$RG_CLEAN_CT")"
ct_empty="$(rg_full "$CT" "$RG_EMPTY_CT")"
for lb in "Container run command" "Command could not be read" "Compose service" "Kubernetes pod spec"; do
  assert "P-603 bad tree: WARN $lb" "$(rg_has "$ct_bad" WARN "$lb")" "yes"
  assert "P-603 clean tree: PASS $lb" "$(rg_has "$ct_clean" PASS "$lb")" "yes"
done
assert "P-603 clean tree raises no WARN or FAIL (the cookbook's run.sh, a compose profile, look-alikes, a tests/ directory)" \
  "$(printf '%s\n' "$ct_clean" | grep -cE '^REC:(WARN|FAIL)' | tr -d ' ')" "0"
assert "P-603 empty tree: SKIP" "$(rg_has "$ct_empty" SKIP "Container privilege")" "yes"
assert "P-603 bad tree: the eight docker run findings and the CI line" \
  "$(rg_locs "$ct_bad" WARN "Container run command")" "apisocket.sh:2 capadd.sh:2 ci.yml:4 hostnet.sh:2 privileged.sh:2 root.sh:2 seccomp.sh:2 socket-dir.sh:2 socket.sh:2"
assert "P-603 bad tree: the unknown option hides a --privileged, so the command is unreadable and not guessed" \
  "$(rg_locs "$ct_bad" WARN "could not be read")" "unknown-option.sh:2"
assert "P-603 bad tree: the six Compose findings" "$(rg_locs "$ct_bad" WARN "Compose service")" "compose.yaml:10 compose.yaml:12 compose.yaml:4 compose.yaml:5 compose.yaml:6 compose.yaml:8"
assert "P-603 bad tree: the six Kubernetes findings" "$(rg_locs "$ct_bad" WARN "Kubernetes pod")" "pod.yaml:10 pod.yaml:11 pod.yaml:16 pod.yaml:4 pod.yaml:5 pod.yaml:9"

# ---------------------------------------------------------------------------
# P-603 cases:  ct_case <R|U|C|K> <yes|no> <relative file> <content>
#   R  a finding in a docker or podman run command     U  a command that could not be read
#   C  a Compose finding                                K  a Kubernetes finding
# ---------------------------------------------------------------------------
ct_label() { case "$1" in R) echo "Container run command";; U) echo "could not be read";; C) echo "Compose service";; K) echo "Kubernetes pod";; esac; }
ct_case() {
  local d out
  d="$(rg_tree)"; printf '%s\n' "$4" | rg_put "$d" "$3"
  out="$(rg_full "$CT" "$d")"
  assert "P-603 $1 $2: $(printf '%s' "$4" | tr '\n' ' ' | cut -c1-100)" "$(rg_has "$out" WARN "$(ct_label "$1")")" "$2"
  rm -rf "$d"
}
run() { ct_case "$1" "$2" scripts/run.sh "$3"; }   # shorthand for a script line

# The cookbook's run.sh passes verbatim; one flag changed at a time gives exactly its own finding.
ct_sh="$(cat "$RG_CLEAN_CT/scripts/run.sh")"
d="$(rg_tree)"; printf '%s\n' "$ct_sh" | rg_put "$d" scripts/run.sh
assert "the cookbook's run.sh (ending in \"\$IMAGE\") raises no WARN or FAIL" "$(rg_full "$CT" "$d" | grep -cE '^REC:(WARN|FAIL)' | tr -d ' ')" "0"
rm -rf "$d"
ct_mutant() { # <description> <sed expression> <expected finding line>
  d="$(rg_tree)"; printf '%s\n' "$ct_sh" | sed "$2" | rg_put "$d" scripts/run.sh
  out="$(rg_full "$CT" "$d")"
  assert "run.sh mutant ($1): reported at the changed line" "$(rg_locs "$out" WARN "Container run command")" "run.sh:$3"
  assert "run.sh mutant ($1): nothing else is reported" "$(printf '%s\n' "$out" | grep -cE '^REC:WARN' | tr -d ' ')" "1"
  rm -rf "$d"
}
ct_mutant "read-only turned off" 's/^  --read-only \\$/  --read-only=false \\/' 3
ct_mutant "root user" 's/--user 10001:10001/--user 0:0/' 6
ct_mutant "host network" 's/--network app-net/--network host/' 11
ct_mutant "docker socket volume" 's#-v app-data:/var/lib/app#-v /var/run/docker.sock:/var/run/docker.sock#' 12
ct_mutant "privileged added" 's/^  --rm \\$/  --rm --privileged \\/' 2
ct_mutant "SYS_ADMIN added" 's/--cap-drop=ALL/--cap-add=SYS_ADMIN/' 4
ct_mutant "no-new-privileges off" 's/no-new-privileges:true/no-new-privileges:false/' 5
ct_mutant "seccomp unconfined" 's/no-new-privileges:true/seccomp=unconfined/' 5

# Privileged mode, every spelling, and the values that mean false.
for f in '--privileged' '--privileged=true' '--privileged=1' '--privileged=True' '--privileged=t'; do run R yes "docker run --rm $f img"; done
for f in '--privileged=false' '--privileged=0' '--privileged=F' '--privileged=False'; do run R no "docker run --rm $f img"; done
# Runtime sockets: the socket, any directory that holds one, after normalising the path; every way of writing a mount.
for s in /var/run/docker.sock /run/docker.sock /var/run/podman/podman.sock /run/podman/podman.sock /run/containerd/containerd.sock /var/run /run / /var /run/user/1000 /run/user '//var///run/../run' /var/run/./docker.sock /var/lib/../run/docker.sock '/var/run/docker.sock/' /var/run/docker.sock/../docker.sock; do
  run R yes "docker run --rm -v $s:/s img"
done
for s in /var/lib/docker /srv/data /var/run/app.sock /var/runner /opt/run/docker.sock.bak app-data ./docker.sock '$PWD/docker.sock'; do run R no "docker run --rm -v $s:/s img"; done
run R yes 'docker run --rm -v /var/run/docker.sock:/s:ro img'
run R yes 'docker run --rm --volume /var/run/docker.sock:/s img'
run R yes 'docker run --rm --volume=/var/run/docker.sock:/s img'
run R yes 'docker run --rm -v/var/run/docker.sock:/s img'
run R yes 'docker run --rm -itv /var/run/docker.sock:/s img'
run R yes 'docker run -dit -v /var/run/docker.sock:/s img'
run R no  'docker run --rm -v /var/run/docker.sock img'
run R yes 'docker run --rm --mount type=bind,source=/var/run/docker.sock,target=/s img'
run R yes 'docker run --rm --mount type=BIND,SRC=/var/run/docker.sock,dst=/s img'
run R yes 'docker run --rm --mount source=/var/run/docker.sock,target=/s,type=bind img'
run R yes 'docker run --rm --mount=type=bind,source=/var/run,target=/r img'
run R yes 'docker run --rm --mount Type=bind,Source=/run/docker.sock,Target=/s img'
run R no  'docker run --rm --mount type=volume,source=data,target=/d img'
run R no  'docker run --rm --mount type=bind,source=/srv/data,target=/d img'
run R no  'docker run --rm --mount type=tmpfs,target=/tmp img'
run R yes 'docker run --rm --use-api-socket img'
run R no  'docker run --rm --use-api-socket=false img'
# Host namespaces.
for f in '--net=host' '--network host' '--net host' '--network=host' '--pid=host' '--pid host' '--ipc=host' '--ipc host'; do run R yes "docker run --rm $f img"; done
for f in '--network bridge' '--network hostile' '--net=none' '--pid container:web' '--ipc shareable' '--network host-gateway' '--add-host host:1.2.3.4'; do run R no "docker run --rm $f img"; done
# Root: only plain decimal non-zero uid[:gid] is read as non-root, and names are never reported.
for f in '--user root' '--user 0' '--user=0' '-u 0:0' '-u0' '--user=00' '--user 000' '--user +0' '--user root:root' '-u root'; do run R yes "docker run --rm $f img"; done
for f in '--user 1000' '--user 1000:1000' '--user=10001:0' '--user app' '-u nobody' '-u 65534' '--userns host' '--user 1000:root'; do run R no "docker run --rm $f img"; done
# Capabilities.
for f in '--cap-add=SYS_ADMIN' '--cap-add sys_admin' '--cap-add CAP_SYS_ADMIN' '--cap-add ALL' '--cap-add=NET_ADMIN' '--cap-add SYS_PTRACE' '--cap-add SYS_MODULE'; do run R yes "docker run --rm $f img"; done
for f in '--cap-add NET_BIND_SERVICE' '--cap-add chown' '--cap-drop ALL' '--cap-drop SYS_ADMIN' '--cap-drop=ALL --cap-add=NET_BIND_SERVICE'; do run R no "docker run --rm $f img"; done
# Security options.
for f in 'seccomp=unconfined' 'apparmor=unconfined' 'no-new-privileges:false' 'no-new-privileges=false' 'label=disable' 'systempaths=unconfined' 'seccomp:unconfined'; do
  run R yes "docker run --rm --security-opt $f img"; run R yes "docker run --rm --security-opt=$f img"
done
for f in 'no-new-privileges' 'no-new-privileges:true' 'seccomp=/etc/docker/profile.json' 'apparmor=docker-default' 'label=type:svirt_t'; do run R no "docker run --rm --security-opt $f img"; done
run R yes 'docker run --rm --read-only=false img'
run R no  'docker run --rm --read-only img'
run R no  'docker run --rm --read-only=true img'
# Absent hardening is not reported: the image or the runtime may supply it.
run R no  'docker run --rm img'
run R no  'docker run -d --name web -p 8080:80 -e MODE=prod nginx'
# Who runs the command: sudo, exec, podman, other subcommands, make and YAML prefixes, chains, continuations.
run R yes 'sudo docker run --rm --privileged img'
run R yes 'exec docker run --rm --privileged img'
run R yes 'podman run --rm --privileged img'
run R yes 'docker container run --rm --privileged img'
run R yes 'docker create --privileged img'
run R yes '/usr/bin/docker run --rm --privileged img'
run R yes 'if docker run --rm --privileged img; then echo ok; fi'
run R yes 'docker run --rm a && docker run --rm --privileged b'
run R yes 'docker run --rm a; docker run --rm --privileged b'
run R yes $'docker run --rm \\\n  --name x \\\n  --privileged \\\n  img'
run R no  'docker run --rm img --privileged --user root -v /var/run/docker.sock:/s'
run R no  'docker run --rm img sh -c "docker run --privileged x"'
run R no  '# docker run --privileged img'
run R no  'echo "docker run --privileged img"'
run R no  "printf '%s\n' 'docker run --privileged img'"
run R no  'docker build --privileged -t img .'
run R no  'docker ps --filter name=app && docker push img'
run R no  'docker compose run --rm --privileged app'
ct_case R yes Makefile $'run:\n\t@docker run --rm --privileged img'
ct_case R yes .github/workflows/ci.yml $'jobs:\n  t:\n    steps:\n      - run: docker run --rm --privileged img'
ct_case R yes .gitlab-ci.yml $'build:\n  script:\n    - docker run --rm --privileged img'
ct_case R yes ci/pipeline.yml $'steps:\n  - label: x\n    command: sudo docker run --privileged img'
ct_case R no  README.md 'docker run --privileged img'
ct_case R no  Dockerfile $'FROM alpine\nRUN echo docker run --privileged'

# Unreadable: the option table is closed, shell syntax before the image is never guessed, and the reason is the cookbook's
# pitfall: an unknown option that takes a value decides where the image name is, so every flag after it could be hidden.
run U yes 'docker run --frobnicate x --privileged img'
run U yes 'docker run --rm --runtime-extra a --privileged img'
run U yes 'docker run $OPTS img'
run U yes 'docker run --rm ${OPTS} img'
run U yes 'docker run --rm `cat opts` img'
run U yes 'docker run --rm $(cat opts) img'
run U yes 'docker run --rm * img'
run U yes 'docker run --rm {a,b} img'
run U yes "sh -c 'docker run --privileged img'"
run U yes 'bash -c "docker run --rm --privileged img"'
run U yes 'env FOO=1 docker run --rm img'
run U yes 'FOO=1 docker run --rm img'
run U yes 'xargs docker run --rm img'
run U yes 'nohup docker run --rm img'
run U yes 'time docker run --rm img'
run U yes 'eval docker run --rm --privileged img'
run U yes "ssh host 'docker run --rm --privileged img'"
run U yes 'x=$(docker run --rm img)'
run U yes 'x=`docker run --rm img`'
run U yes 'docker --context x run --rm --privileged img'
run U yes 'docker -H tcp://h:2375 run --rm img'
run U yes 'docker run --rm'
run U yes 'docker run --rm | tee out'
run U yes 'docker run --rm > out img'
run U yes 'docker run --rm --user "$(id -u):$(id -g)" img'
run U yes 'docker run --rm --user "$UID" img'
run U yes 'docker run --rm -v "$SOCK:/s" img'
run U yes 'docker run --rm --network "$NET" img'
run U yes 'docker run --rm --cap-add "$CAP" img'
run U yes 'docker run --rm --security-opt "$OPT" img'
run U yes 'docker run --rm --privileged="$P" img'
run U yes 'docker run --rm --mount "type=bind,source=$SRC,target=/s" img'
run U yes 'docker run --rm "$IMAGE" --flag'
run U yes 'docker run --rm "$IMAGE" sleep 1'
run U no  'docker run --rm "$IMAGE"'
run U no  'docker run --rm -e "TOKEN=$TOKEN" -e "A=${B}" --label "x=$Y" --name "$NAME" img'
run U no  'docker run --rm -v "$PWD:/data" -v "${PWD}/c:/c" -v "$HOME/.cache:/cache" -v "$(pwd)/d:/d" img'
run U no  'docker run --rm --mount "type=bind,source=$PWD,target=/d" img'
run U no  'docker run --rm -it --init -d -P -q img'
run U no  'docker run --rm -itu 1000:1000 -e A=1 -p 80:80 -w /app -h box -m 1g -c 512 -l k=v -a stdout img'
run U no  'docker run --rm --gpus all --restart unless-stopped --pull always --platform linux/amd64 --detach-keys ctrl-x --sig-proxy=false img'
run U no  'docker run --rm --entrypoint "" --ulimit nofile=1024 --umask 077 --annotation a=b --storage-opt size=1g img'
run U no  'docker run --rm -- img'
# A command that is not docker run is never read at all.
run U no  'docker --version'
run U no  'echo $(docker ps -q)'
run U no  'docker exec -it web sh'

# Compose.
ctc() { ct_case C "$1" deploy/compose.yaml "services:
  app:
    image: x
$2"; }
ctc yes '    privileged: true'
ctc yes '    privileged: yes'
ctc yes '    privileged: "true"'
ctc no  '    privileged: false'
ctc no  '    privileged: no'
ctc yes '    network_mode: host'
ctc yes '    network_mode: "host"'
ctc no  '    network_mode: bridge'
ctc no  '    network_mode: service:db'
ctc yes '    pid: host'
ctc yes '    ipc: host'
ctc no  '    pid: "service:db"'
ctc yes '    user: root'
ctc yes '    user: "0"'
ctc yes '    user: 0:0'
ctc no  '    user: "10001:10001"'
ctc no  '    user: app'
ctc yes $'    cap_add:\n      - SYS_ADMIN'
ctc yes $'    cap_add:\n    - ALL'
ctc yes $'    cap_add:\n      - NET_BIND_SERVICE\n      - "sys_ptrace"'
ctc yes '    cap_add: [NET_BIND_SERVICE, SYS_PTRACE]'
ctc no  $'    cap_add:\n      - NET_BIND_SERVICE'
ctc no  '    cap_drop: [ALL]'
ctc yes $'    security_opt:\n      - seccomp:unconfined'
ctc yes $'    security_opt:\n      - "apparmor=unconfined"'
ctc yes '    security_opt: ["no-new-privileges:false"]'
ctc no  $'    security_opt:\n      - no-new-privileges:true'
ctc yes $'    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock'
ctc yes $'    volumes:\n      - "/var/run/docker.sock:/s:ro"'
ctc yes $'    volumes:\n    - /var/run:/var/run'
ctc yes $'    volumes:\n      - type: bind\n        source: /var/run/docker.sock\n        target: /s'
ctc yes $'    volumes:\n      - source: /var/run/docker.sock\n        target: /s\n        type: bind'
ctc yes $'    volumes:\n      - type: bind\n        src: /run\n        target: /r'
ctc no  $'    volumes:\n      - type: volume\n        source: /var/run/docker.sock\n        target: /s'
ctc no  $'    volumes:\n      - app-data:/var/lib/app\n      - ./data:/data\n      - /srv/data:/data'
ctc yes '    use_api_socket: true'
ctc yes $'    environment:\n      X: y\n    privileged: true'
ct_case C no deploy/compose.yaml $'user: root\nservices:\n  app:\n    image: x'
ct_case C yes deploy/compose.yaml $'x-weak: &weak\n  privileged: true\nservices:\n  app:\n    <<: *weak\n    image: x'
ct_case C no deploy/compose.yaml $'services:\n  app:\n    image: x\n    command: ["sh", "-c", "echo privileged: true"]'
ct_case C no deploy/compose.yaml $'services:\n  app:\n    # privileged: true\n    image: x'

# Kubernetes.
ctk() { ct_case K "$1" deploy/pod.yaml "apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
$2"; }
ctk yes '      securityContext:
        privileged: true'
ctk no  '      securityContext:
        privileged: false'
ctk yes '  hostNetwork: true'
ctk yes '  hostPID: true'
ctk yes '  hostIPC: true'
ctk no  '  hostNetwork: false'
ctk yes '      securityContext:
        runAsUser: 0'
ctk no  '      securityContext:
        runAsUser: 10001'
ctk yes '      securityContext:
        runAsNonRoot: false'
ctk no  '      securityContext:
        runAsNonRoot: true'
ctk yes '      securityContext:
        allowPrivilegeEscalation: true'
ctk no  '      securityContext:
        allowPrivilegeEscalation: false'
ctk yes '      securityContext:
        capabilities:
          add: ["SYS_ADMIN"]'
ctk yes '      securityContext:
        capabilities:
          add:
            - NET_BIND_SERVICE
            - SYS_PTRACE'
ctk no  '      securityContext:
        capabilities:
          drop: ["ALL"]
          add: ["NET_BIND_SERVICE"]'
ctk yes '  volumes:
    - name: sock
      hostPath:
        path: /var/run/docker.sock'
ctk yes '  volumes:
    - name: sock
      hostPath:
        path: /var/run'
ctk no  '  volumes:
    - name: data
      hostPath:
        path: /srv/app-data'
ctk no  '  volumes:
    - name: data
      emptyDir: {}'
ct_case K no deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      env:\n        - name: path\n          value: /var/run/docker.sock'

# ---------------------------------------------------------------------------
# P-603 robustness
# ---------------------------------------------------------------------------
# The location is the line of the option, not of the command: a multi-line docker run points at the flag itself.
d="$(rg_tree)"; printf '#!/bin/sh\ndocker run \\\n  --rm \\\n  --name x \\\n  --privileged \\\n  -e A=1 \\\n  img\n' | rg_put "$d" scripts/run.sh
assert "P-603 a multi-line docker run reports the line of --privileged" "$(rg_locs "$(rg_full "$CT" "$d")" WARN "Container run command")" "run.sh:5"
rm -rf "$d"
d="$(rg_tree)"; printf '#!/bin/sh\ndocker run \\\n  --rm \\\n  --frobnicate x \\\n  img\n' | rg_put "$d" scripts/run.sh
assert "P-603 an unreadable multi-line command is reported at the command's first line" "$(rg_locs "$(rg_full "$CT" "$d")" WARN "could not be read")" "run.sh:2"
rm -rf "$d"

# A scanned file's name is attacker-controlled: it must neither run anything nor lose the finding.
hn="$(rg_tree)"
for n in 'x|e;cmd;|.sh' 'a b.sh' "q'q.sh" 'dq"dq.sh' '$(touch PWNED).sh' '`touch PWNED`.sh' '-rf.sh' '*.sh'; do
  printf '#!/bin/sh\ndocker run --rm --privileged img\n' | rg_put "$hn" "scripts/$n"
done
printf 'services:\n  a:\n    privileged: true\n' | rg_put "$hn" 'deploy/x|e;cmd;|.yaml'
hn_out="$(cd "$hn" && rg_full "$CT" "$hn")"
assert "P-603 hostile script names: every command is still reported" "$(printf '%s\n' "$hn_out" | grep -c '^FND:.*\.sh:2$' | tr -d ' ')" "8"
assert "P-603 hostile Compose file name: the finding is still reported" "$(printf '%s\n' "$hn_out" | grep -c '^FND:.*\.yaml:3$' | tr -d ' ')" "1"
assert "P-603 hostile names: nothing was executed" "$([[ -e "$hn/PWNED" || -e "$ROOT/PWNED" ]] && echo yes || echo no)" "no"
rm -rf "$hn"

# A credential on a flagged line never reaches the output: findings are locations, never text.
mk="$(rg_tree)"
printf '#!/bin/sh\ndocker run --rm -e API_TOKEN=RGMARK603SECRET --privileged img\n' | rg_put "$mk" scripts/run.sh
printf 'services:\n  a:\n    environment:\n      TOKEN: RGMARK603SECRET\n    privileged: true\n' | rg_put "$mk" deploy/compose.yaml
mk_out="$(rg_full "$CT" "$mk")"
assert "P-603 the marked tree still produces both findings" "$(rg_locs "$mk_out" WARN "Container run command") $(rg_locs "$mk_out" WARN "Compose service")" "run.sh:2 compose.yaml:5"
assert "P-603 a planted credential never appears in any output" "$(printf '%s\n' "$mk_out" | grep -c RGMARK603SECRET | tr -d ' ')" "0"
rm -rf "$mk"

# A parser that fails must never read as "nothing found": each shim fails only its own awk program, not the file lister.
real_awk="$(command -v awk)"
shim="$(rg_tree)"
printf '#!/bin/sh\ncase "$*" in *"function parseopts("*|*"function evalvol("*) exit 2;; esac\nexec %s "$@"\n' "$real_awk" > "$shim/awk"; chmod +x "$shim/awk"
for t in "$RG_BAD_CT" "$RG_CLEAN_CT"; do
  fo="$( ( PATH="$shim:$PATH"; export PATH; rg_full "$CT" "$t" ) )"
  assert "P-603 failing parsers on $(basename "$t"): a Parser coverage WARN is recorded" "$(rg_has "$fo" WARN "Parser coverage")" "yes"
  assert "P-603 failing parsers on $(basename "$t"): no PASS or SKIP is recorded" "$(printf '%s\n' "$fo" | grep -cE '^REC:(PASS|SKIP)' | tr -d ' ')" "0"
done
rm -rf "$shim"
shim="$(rg_tree)"
printf '#!/bin/sh\ncase "$*" in *"function evalvol("*) exit 2;; esac\nexec %s "$@"\n' "$real_awk" > "$shim/awk"; chmod +x "$shim/awk"
fo="$( ( PATH="$shim:$PATH"; export PATH; rg_full "$CT" "$RG_CLEAN_CT" ) )"
assert "P-603 only the YAML parser failing: the run-command records are still produced" "$(rg_has "$fo" PASS "Container run command")" "yes"
assert "P-603 only the YAML parser failing: no Compose or Kubernetes PASS is recorded" "$(printf '%s\n' "$fo" | grep -cE '^REC:PASS\|P-603 (Compose|Kubernetes)' | tr -d ' ')" "0"
assert "P-603 only the YAML parser failing: the failure is reported" "$(rg_has "$fo" WARN "Parser coverage")" "yes"
rm -rf "$shim"

# A file list far over the 128 KiB single-string limit still reports findings (files are arguments, never the environment).
bg="$(rg_tree)"; bgdir="$bg/scripts/$(printf 'd%.0s' $(seq 1 120))/$(printf 'e%.0s' $(seq 1 120))"; mkdir -p "$bgdir"
bgi=0; while [[ $bgi -lt 700 ]]; do
  printf '#!/bin/sh\ndocker run --rm --user 1000 img\n' > "$bgdir/run-$bgi-$(printf 'x%.0s' $(seq 1 90)).sh"; bgi=$((bgi + 1))
done
printf '#!/bin/sh\ndocker run --rm --privileged img\n' > "$bgdir/aaa-weak.sh"
bg_list_bytes="$(find "$bg" -name '*.sh' | wc -c | tr -d ' ')"
bg_out="$(rg_full "$CT" "$bg")"
assert "P-603 the big tree's file list is over 128 KiB" "$([[ "$bg_list_bytes" -gt 131072 ]] && echo yes || echo "no: $bg_list_bytes")" "yes"
assert "P-603 a privileged command among 700 long-named scripts is still reported" "$(rg_locs "$bg_out" WARN "Container run command")" "aaa-weak.sh:2"
assert "P-603 the big tree records no parser failure" "$(rg_has "$bg_out" WARN "Parser coverage")" "no"
rm -rf "$bg"

# The same results under a scan root named like a pruned directory.
vr="$(rg_tree)"; mkdir -p "$vr/vendor"; cp -R "$RG_BAD_CT"/. "$vr/vendor/"
assert "P-603 a scan root named vendor gives the same findings as under any other name" \
  "$(rg_full "$CT" "$vr/vendor" | grep -E '^(REC|FND):' | sed "s#$vr/vendor#R#" | sort | tr '\n' '|' | cksum)" \
  "$(rg_full "$CT" "$RG_BAD_CT" | grep -E '^(REC|FND):' | sed "s#$RG_BAD_CT#R#" | sort | tr '\n' '|' | cksum)"
rm -rf "$vr"

# The path functions both awk programs carry (normalising a mount source and recognising a runtime socket) are one
# definition written twice: they must stay identical.
rg_fn() { awk '/^function nrm\(/{on=1} on{print} on && /^function sockbad\(/{inb=1} inb && /^}$/{exit}' "$1"; }
assert "P-603 the two awk programs carry the same nrm and sockbad" "$([[ -n "$(rg_fn "$CT")" && "$(awk "/^AWK_RUN='/{on=1} /^AWK_YAML='/{on=0} on" "$CT" | awk '/^function nrm\(/{on=1} on{print} on && /^function sockbad\(/{inb=1} inb && /^}$/{exit}')" == "$(awk "/^AWK_YAML='/{on=1} on" "$CT" | awk '/^function nrm\(/{on=1} on{print} on && /^function sockbad\(/{inb=1} inb && /^}$/{exit}')" ]] && echo yes || echo no)" "yes"

# The same comparison against a pinned list, so it does not depend on which Docker (if any) runs the tests. RAN 2026-12-11:
# `docker run --help` of Docker CLI 24.0.9, 25.0.5, 26.1.4, 27.5.1, 28.0.4, 28.1.1, 28.3.3, 28.4.0, 28.5.2, 29.10.2 (the docker:<version>-cli images, no daemon),
# 105 distinct options, and no option changes between taking a value and not taking one across them. The local
# comparison below failed on a CI runner whose older CLI still lists --kernel-memory, which the table lacked; the Windows-only
# --cpu-count, --cpu-percent, --io-maxbandwidth and --io-maxiops were absent too. All five take a value.
ct_pinned_opts="
  add-host annotation attach blkio-weight blkio-weight-device cap-add cap-drop cgroup-parent cgroupns cidfile
  cpu-count cpu-percent cpu-period cpu-quota cpu-rt-period cpu-rt-runtime cpu-shares cpus cpuset-cpus
  cpuset-mems detach detach-keys device device-cgroup-rule device-read-bps device-read-iops device-write-bps
  device-write-iops disable-content-trust dns dns-option dns-search domainname entrypoint env env-file expose
  gpus group-add health-cmd health-interval health-retries health-start-interval health-start-period
  health-timeout help hostname init interactive io-maxbandwidth io-maxiops ip ip6 ipc isolation kernel-memory
  label label-file link link-local-ip log-driver log-opt mac-address memory memory-reservation memory-swap
  memory-swappiness mount name network network-alias no-healthcheck oom-kill-disable oom-score-adj pid
  pids-limit platform privileged publish publish-all pull quiet read-only restart rm runtime security-opt
  shm-size sig-proxy stop-signal stop-timeout storage-opt sysctl tmpfs tty ulimit umask use-api-socket user
  userns uts volume volume-driver volumes-from workdir
"
ct_pinned_missing=""
for o in $ct_pinned_opts; do grep -qF -- " --$o " "$CT" || ct_pinned_missing="$ct_pinned_missing --$o"; done
assert "P-603 the closed option table covers every docker run option listed by Docker CLI 24 to 29" "${ct_pinned_missing:-none}" "none"
for ct_o in cpu-count cpu-percent io-maxbandwidth io-maxiops kernel-memory; do
  run U no "docker run --$ct_o 4 img"
  run R yes "docker run --$ct_o 4 --privileged img"
  run R yes "docker run --$ct_o=4 --privileged img"
done

# The closed option table must cover every option the Docker CLI lists, so a new release cannot slip an option past it.
if command -v docker >/dev/null 2>&1 && docker run --help >/dev/null 2>&1; then
  ct_opts="$(docker run --help 2>&1 | grep -oE '^ +(-[A-Za-z], )?--[a-z0-9-]+' | grep -oE -- '--[a-z0-9-]+')"
  ct_missing=""
  for o in $ct_opts; do grep -qF -- " $o " "$CT" || ct_missing="$ct_missing $o"; done
  assert "P-603 the closed option table covers every option of this Docker CLI's docker run --help" "${ct_missing:-none}" "none"
else
  echo "  SKIPPED: docker CLI not available; the option table was not compared with docker run --help"
fi

# ---------------------------------------------------------------------------
# P-603 review round: attached short-flag values and expansion prefixes (docker run)
# ---------------------------------------------------------------------------
# RAN, 2026-12-11, docker 29.9.2 (Docker Desktop daemon, debian:stable-slim):
#   docker run -u=0 ... id            -> uid=0(root)      an attached short value loses ONE leading "="
#   docker run -u0 ... id             -> uid=0(root)
#   docker run -iu=root ... id        -> uid=0(root)      the same inside a cluster of short flags
#   docker run -iv=/tmp:/mnt ... ls   -> /mnt exists      -v=SRC:DST mounts SRC
#   docker run -u '=0' ... id         -> "unable to find user =0"   a separate word keeps its "=" literally
# so -u=0 is a root container and -u '=0' is not: only the attached form is stripped.
ct_any() { # <expect yes|no> <relative file> <content>: a finding (R) or an unreadable warning (U), never a clean pass
  local d out got
  d="$(rg_tree)"; printf '%s\n' "$3" | rg_put "$d" "$2"
  out="$(rg_full "$CT" "$d")"
  got=no; { [[ "$(rg_has "$out" WARN "Container run command")" == yes || "$(rg_has "$out" WARN "could not be read")" == yes ]]; } && got=yes
  assert "P-603 R-or-U $1: $(printf '%s' "$3" | tr '\n' ' ' | cut -c1-100)" "$got" "$1"
  rm -rf "$d"
}
run R yes 'docker run -u=0 img'
run R yes 'docker run -u=root img'
run R yes 'docker run -u=0:0 img'
run R yes 'docker run -itu=root img'
run R yes 'docker run -iu=0 img'
run R yes 'docker run -u0 img'
run R yes 'docker run -u0:0 img'
run R yes 'docker run -v=/var/run/docker.sock:/s img'
run R yes 'docker run -itv=/run/docker.sock:/x img'
run R yes 'docker run -iv=/var/run:/var/run img'
run R yes 'docker run -v/var/run/docker.sock:/s img'
run R no  'docker run -u=1000 img'
run R no  'docker run -u=10001:10001 img'
run R no  'docker run -itu=1000 img'
run R no  'docker run -v=/data:/data img'
run R no  'docker run -itv=/srv/app:/app img'
run R no  "docker run -u '=0' img"
run R yes 'docker run -u 0 img'

# An expansion in a mount source is safe only when what follows it is: $PWD/../../var/run/docker.sock is the host's.
run R yes 'docker run -v "$PWD/var/run/docker.sock:/s" img'
run R yes 'docker run --mount type=bind,source="$PWD"/docker.sock,target=/s img'
run R no  'docker run -v "$PWD/data:/data" img'
run R no  'docker run -v "${HOME}/.cache:/c" img'
run R no  'docker run --mount type=bind,source="$PWD"/data,target=/d img'
run R no  'docker run -v "$PWD:/work" img'
ct_any yes scripts/run.sh 'docker run -v "$PWD/../../var/run/docker.sock:/s" img'
ct_any yes scripts/run.sh 'docker run -v "${HOME}/../../../run/docker.sock:/s" img'
ct_any yes scripts/run.sh 'docker run -v "$(pwd)/../..:/mnt" img'
ct_any yes scripts/run.sh 'docker run -v "$PWD/../x:/x" img'
ct_any yes scripts/run.sh 'docker run --mount type=bind,source="$PWD"/../..,target=/h img'
ct_any yes scripts/run.sh 'docker run -v "$PWD/$X:/x" img'
ct_any yes scripts/run.sh 'docker run -v "$PWD/`echo x`:/x" img'
ct_any yes scripts/run.sh 'docker run -v "$PWD/$(id):/x" img'
ct_any no  scripts/run.sh 'docker run -v "$PWD/a/../data:/data" img'
ct_any no  scripts/run.sh 'docker run -v "$PWD/./data//sub:/d" img'

# ---------------------------------------------------------------------------
# P-603 review round: YAML comments, anchors and tags
# ---------------------------------------------------------------------------
# A value that is only a comment is empty, and its real value is on a following, deeper line; an anchor (&name) or a tag
# (!tag, !!str) in front of a value is not part of it.
ctc2() { ct_case C "$1" deploy/compose.yaml "services:
  app:
    image: x
$2"; }
ctc2 yes '    privileged: true # note'
ctc2 yes '    privileged: true   #note'
ctc2 yes $'    privileged: # why\n      true'
ctc2 yes $'    privileged: #comment\n      &p true'
ctc2 yes '    privileged: &p true'
ctc2 yes '    privileged: !!bool true'
ctc2 yes '    user: &u root'
ctc2 yes '    user: !!str root'
ctc2 yes '    user: &u "0"'
ctc2 yes '    network_mode: !!str host'
ctc2 yes '    network_mode: &n host # shared'
ctc2 yes $'    pid: # note\n      host'
ctc2 yes $'    cap_add: # note\n      - &c SYS_ADMIN'
ctc2 yes $'    cap_add:\n      - !!str ALL # all of them'
ctc2 yes $'    security_opt:\n      - &s "seccomp=unconfined"'
ctc2 yes $'    volumes:\n      - &v /var/run/docker.sock:/s'
ctc2 yes $'    volumes:\n      - type: bind\n        source: &src /var/run/docker.sock\n        target: /s'
ctc2 no  '    privileged: false # why'
ctc2 no  '    privileged: &p false'
ctc2 no  '    privileged: "true # not a comment"'
ctc2 no  $'    privileged: # note\n      false'
ctc2 no  '    user: "root # not a comment"'
ctc2 no  '    user: &u app'
ctc2 no  '    network_mode: "ho#st"'
ctc2 no  $'    cap_add:\n      - &c NET_RAW'
ctc2 no  '    command: "echo privileged: true # x"'
ctk2() { ct_case K "$1" deploy/pod.yaml "apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
$2"; }
ctk2 yes '      securityContext:
        privileged: true # needed'
ctk2 yes '      securityContext:
        privileged: !!bool true'
ctk2 yes '      securityContext:
        runAsUser: &u 0'
ctk2 yes '      securityContext:
        runAsUser: # note
          0'
ctk2 yes '      securityContext:
        runAsNonRoot: &r false'
ctk2 yes '  hostNetwork: &h true'
ctk2 no  '      securityContext:
        privileged: false # why'
ctk2 no  '      securityContext:
        runAsUser: &u 10001'

# ---------------------------------------------------------------------------
# P-603 review round: YAML flow style ({...} and [...]) in Compose and Kubernetes
# ---------------------------------------------------------------------------
# A flow collection is the same data as a block one. A flow value the reader cannot parse under an audited key
# (securityContext, capabilities, hostPath, volumes, a volume item, a service) is reported as unreadable, never judged
# clean: the Compose and Kubernetes PASS records are withheld while one exists.
ctf() { ct_case C "$1" deploy/compose.yaml "services:
  app:
    image: x
$2"; }
ctf yes '    volumes: [/var/run/docker.sock:/s]'
ctf yes '    volumes: ["/data:/d", "/var/run/docker.sock:/var/run/docker.sock"]'
ctf yes '    volumes: [{type: bind, source: /var/run/docker.sock, target: /s}]'
ctf yes '    volumes: [ {source: /var/run/docker.sock, target: /s, type: bind} ]'
ctf yes $'    volumes:\n      - {type: bind, source: /var/run/docker.sock, target: /s}'
ctf yes $'    volumes:\n      - {source: /run/docker.sock, target: /s, type: bind}'
ctf yes $'    volumes: [\n      "/var/run/docker.sock:/s",\n      "/data:/d"\n    ]'
ctf yes '    cap_add: ["NET_RAW", ALL]'
ctf yes '    security_opt: ["seccomp=unconfined"]'
ctf no  '    volumes: ["/data:/d", "/srv/dockers:/x"]'
ctf no  '    volumes: [{type: volume, source: data, target: /d}]'
ctf no  '    volumes: [{type: bind, source: /srv/data, target: /d}]'
ctf no  $'    volumes:\n      - {type: bind, source: /srv/data, target: /d}'
ctf no  '    cap_add: [NET_RAW]'
ctf no  '    command: ["sh", "-c", "echo privileged: true"]'
ctf no  '    environment: {privileged: "true", user: root}'
ctf no  '    labels: {privileged: "true"}'
ctf no  '    healthcheck: {test: ["CMD", "true"], interval: 5s}'
ct_case C yes deploy/compose.yaml 'services: {app: {image: x, privileged: true}}'
ct_case C yes deploy/compose.yaml $'services:\n  app: {image: x, network_mode: host}'
ct_case C yes deploy/compose.yaml $'services:\n  app: {image: x, user: root}'
ct_case C yes deploy/compose.yaml 'services: {app: {image: x, cap_add: [SYS_ADMIN], volumes: ["/var/run/docker.sock:/s"]}}'
ct_case C no  deploy/compose.yaml 'services: {app: {image: x, privileged: false, user: "10001"}}'
ct_case C no  deploy/compose.yaml 'services: {app: {image: x, volumes: ["/data:/d"], cap_add: [NET_RAW]}}'
ctk3() { ct_case K "$1" deploy/pod.yaml "apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
$2"; }
ctk3 yes '      securityContext: {privileged: true}'
ctk3 yes '      securityContext: {runAsUser: 0}'
ctk3 yes '      securityContext: {runAsNonRoot: false}'
ctk3 yes '      securityContext: {allowPrivilegeEscalation: true}'
ctk3 yes '      securityContext: {capabilities: {add: [SYS_ADMIN]}}'
ctk3 yes '      securityContext: {capabilities: {add: ["ALL"], drop: [NET_RAW]}}'
ctk3 yes $'      securityContext:\n        capabilities: {add: [SYS_ADMIN]}'
ctk3 no  '      securityContext: {privileged: false, runAsNonRoot: true}'
ctk3 no  '      securityContext: {runAsUser: 10001}'
ctk3 no  '      securityContext: {capabilities: {drop: [ALL]}}'
ct_case K yes deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  volumes: [{name: s, hostPath: {path: /var/run/docker.sock}}]\n  containers: []'
ct_case K yes deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  volumes:\n    - name: s\n      hostPath: {path: /var/run/docker.sock, type: Socket}'
ct_case K yes deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  volumes:\n    - {name: s, hostPath: {path: /run/containerd/containerd.sock}}'
ct_case K no  deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  volumes: [{name: d, emptyDir: {}}]\n  containers: []'
ct_case K no  deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  volumes: [{name: d, hostPath: {path: /srv/data}}]\n  containers: []'

# Unparseable flow values: unreadable, and no Compose or Kubernetes PASS while one exists.
ct_unread() { # <relative file> <content>
  local d out
  d="$(rg_tree)"; printf '%s\n' "$2" | rg_put "$d" "$1"
  out="$(rg_full "$CT" "$d")"
  assert "P-603 unreadable flow value is reported: $(printf '%s' "$2" | tr '\n' ' ' | cut -c1-90)" "$(rg_has "$out" WARN "could not be read")" "yes"
  assert "P-603 unreadable flow value: no Compose or Kubernetes PASS is recorded" "$(printf '%s\n' "$out" | grep -cE '^REC:PASS\|P-603 (Compose|Kubernetes)' | tr -d ' ')" "0"
  rm -rf "$d"
}
ct_unread deploy/compose.yaml $'services:\n  app:\n    image: x\n    volumes: [/var/run/docker.sock:/s'
ct_unread deploy/compose.yaml $'services:\n  app:\n    image: x\n    volumes: {'
ct_unread deploy/compose.yaml 'services: {app: {image: x, privileged: true}'
ct_unread deploy/compose.yaml $'services:\n  app:\n    image: x\n    volumes: [[[[[[[[[[[[[[[[[[[[a]]]]]]]]]]]]]]]]]]]]'
ct_unread deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      securityContext: {privileged: true'
ct_unread deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      securityContext: {capabilities: {add: [SYS_ADMIN}]}'

# Hostile flow input is bounded: depth over 12, a value over 4096 characters, and an unterminated multi-line value are
# unreadable (never a PASS) and finish promptly.
ct_unread deploy/compose.yaml "services:
  app:
    image: x
    volumes: $(printf '[%.0s' $(seq 1 13))a$(printf ']%.0s' $(seq 1 13))"
ct_unread deploy/compose.yaml "services:
  app:
    image: x
    volumes: [\"$(printf 'a%.0s' $(seq 1 4200))\"]"
ct_unread deploy/pod.yaml "apiVersion: v1
kind: Pod
spec:
  containers:
    - name: a
      securityContext: {privileged: true,
$(for i in $(seq 1 205); do printf '        x%d: 1,\n' "$i"; done)"
ct_case C no deploy/compose.yaml "services:
  app:
    image: x
    volumes: $(printf '[%.0s' $(seq 1 12))a$(printf ']%.0s' $(seq 1 12))"
# A tests/ copy of a bad flow value is excluded like every other path in the family.
ct_case C no tests/compose.yaml 'services: {app: {image: x, privileged: true}}'

# ---------------------------------------------------------------------------
# P-603 second review round: comments in multi-line flow values, every flow failure reported, block scalars,
# quoted keys, and loose candidate accounting
# ---------------------------------------------------------------------------
# 1. A comment inside a multi-line flow value is removed line by line, with the quote state carried across lines, before
#    the lines are joined. A "#" inside a quoted string is text, and "#" in a plain scalar without a space before it is text.
ctk5() { # <yes|no> <body under "- name: app">; a "no" case must also have been read completely (no unreadable value)
  ct_case K "$1" deploy/pod.yaml "apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
$2"
  [[ "$1" == yes ]] || ct_case U no deploy/pod.yaml "apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
$2"
}
ctk5 yes '      securityContext: {
        runAsUser: 10001, # keep unprivileged
        privileged: true
      }'
ctk5 yes '      securityContext: { # a note
        privileged: true
      }'
ctk5 yes "      securityContext: {
        runAsUser: 10001, # it's {broken [ \"
        privileged: true
      }"
ctk5 yes '      securityContext: {
        # keep this unprivileged
        runAsUser: 10001,
        privileged: true
      }'
ctk5 yes '      securityContext: {
        label: "a # b",
        privileged: true
      }'
ctk5 yes "      securityContext: {
        label: 'a # b, it''s',
        privileged: true
      }"
ctk5 yes '      securityContext: {
        label: "first line
          # still inside the string",
        privileged: true
      }'
ctk5 yes '      securityContext: {
        label: a#b,
        privileged: true
      }'
ctk5 no '      securityContext: {
        runAsUser: 10001, # privileged: true
        runAsNonRoot: true
      }'
ctk5 no '      securityContext: {
        runAsUser: 10001,
        # privileged: true,
        runAsNonRoot: true
      }'
ctk5 no '      securityContext: {
        label: "a # privileged: true",
        runAsNonRoot: true
      }'
ctk5 no '      securityContext: { # {{{ [[[ " unbalanced in a comment
        runAsNonRoot: true
      }'
ctf yes '    cap_add: [
      NET_RAW, # drop it? "
      SYS_ADMIN
    ]'
ctf yes '    cap_add: [ # note
      SYS_ADMIN ]'
ctf yes '    volumes: [
      "/data#x:/d", # comment
      "/var/run/docker.sock:/s"
    ]'
ctf yes '    cap_add: ["NET_RAW
      # not a comment", SYS_ADMIN]'
ctf no '    volumes: [
      "/data:/d", # "/var/run/docker.sock:/s"
      "/srv:/x"
    ]'
ct_unread deploy/compose.yaml $'services:\n  app:\n    image: x\n    cap_add: [ "abc # x\n      SYS_ADMIN ]'

# 2. Every flow parse failure is reported, under any key, and the lines the failed flow had buffered are read again as
#    block YAML, so a setting after a malformed or oversized value is still found.
ct_unread deploy/compose.yaml $'services:\n  app:\n    image: x\n    privileged: false\n    foo: [a, b'
ct_unread deploy/compose.yaml $'services:\n  app:\n    image: x\n    privileged: false\n    environment: {A: 1,'
ct_unread deploy/compose.yaml $'services:\n  app:\n    image: x\n    privileged: false\n    command: ["sh", "-c"'
ct_unread deploy/compose.yaml "services:
  app:
    image: x
    privileged: false
    x-data: {
$(for i in $(seq 1 300); do printf '      a%d: 1,\n' "$i"; done)
    }"
ct_unread deploy/compose.yaml "services:
  app:
    image: x
    privileged: false
    x-big: {\"a\": \"$(printf 'a%.0s' $(seq 1 4200))\"}"
ct_unread deploy/compose.yaml $'services:\n  app:\n    image: x\n    labels2: {a: 1\n    privileged: true'
rg2_big="services:
  app:
    image: x
    x-data: {
$(for i in $(seq 1 250); do printf '      a%d: 1,\n' "$i"; done)
      privileged: true,
$(for i in $(seq 1 49); do printf '      b%d: 1,\n' "$i"; done)
    }"
ct_case C yes deploy/compose.yaml "$rg2_big"
ct_unread deploy/compose.yaml "$rg2_big"
ctf yes $'    labels2: {a: 1\n    privileged: true'
ctf yes $'    x-opts: [a, b\n    network_mode: host'
ctk5 yes '      resources: {limits: {cpu: 1
      securityContext:
        privileged: true'
ctk5 yes '      securityContext: {runAsUser: 1000
        privileged: true'
ct_case K yes deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  extra: [a\n  hostNetwork: true\n  containers: []'
# A multi-line JSON document larger than the flow limits is read in pieces: the unreadable whole is reported, the small
# objects inside it are read, and the one with privileged set is found.
rg2_json="{
  \"services\": {
    \"bad\": {
      \"image\": \"x\",
      \"privileged\": true
    },
$(for i in $(seq 1 60); do printf '    "s%d": {\n      "image": "x",\n      "privileged": false\n    },\n' "$i"; done)
    \"last\": {\"image\": \"x\"}
  }
}"
ct_case C yes deploy/compose.yaml "$rg2_json"
ct_unread deploy/compose.yaml "$rg2_json"
rg2_json_ok="{
  \"services\": {
    \"a\": {\"image\": \"x\", \"privileged\": false},
    \"b\": {
      \"image\": \"x\",
      \"user\": \"10001\"
    }
  }
}"
ct_case C no deploy/compose.yaml "$rg2_json_ok"
ct_case U no deploy/compose.yaml "$rg2_json_ok"
ct_case C yes deploy/compose.yaml '{"services": {"web": {"image": "x", "user": "root"}}}'
ct_case C yes deploy/compose.yaml $'{\n  "services": {\n    "web": {\n      "image": "x",\n      "user": "0"\n    }\n  }\n}'
ct_case C no deploy/compose.yaml '{"services": {"web": {"image": "x", "user": "10001"}}}'
ct_case K yes deploy/pod.yaml '{"apiVersion": "v1", "kind": "Pod", "spec": {"hostNetwork": true}}'

# Block scalars (| and >) are text: they cannot start a flow, and what is written inside them is not a setting.
ctf yes $'    command: |\n      {\n      echo hi\n    privileged: true'
ct_case U no deploy/compose.yaml $'services:\n  app:\n    image: x\n    command: |\n      {\n      echo hi\n    privileged: true'
ctf no  $'    command: |\n      privileged: true'
ctf no  $'    command: |\n      user: root\n      network_mode: host'
ctf no  $'    command:\n      - |\n        privileged: true\n    image: y'
ctf no  $'    environment:\n      SCRIPT: |\n        privileged: true\n      OTHER: x'
ctf yes $'    environment:\n      SCRIPT: |\n        echo hi\n    privileged: true'
for rg2_h in '|' '|-' '>' '>+' '|2' '>-2' '| # a comment' '!!str |' '&anchor >'; do
  ctf no  "    command: $rg2_h
      privileged: true
      cap_add: [SYS_ADMIN]"
  ctf yes "    command: $rg2_h
      echo
    privileged: true"
done
ctk5 no '      args: |
        securityContext: {privileged: true}
        hostNetwork: true'
ctk5 yes '      args: |
        echo
      securityContext: {privileged: true}'

# 3. Quoted keys are keys. Every key the check audits is found when it is quoted, in a file whose only mention of it is
#    the quoted key (so the file selection must find it too).
for rg2_kv in '"privileged": true' "'privileged': true" '"user": root' "'user': 0" '"pid": host' '"ipc": host' '"network_mode": host' '"use_api_socket": true'; do
  ctf yes "    $rg2_kv"
done
for rg2_kv in '"privileged": false' '"user": "10001"' '"pid": "container:x"' '"network_mode": bridge'; do
  ctf no "    $rg2_kv"
done
ctf yes $'    "volumes":\n      - /var/run/docker.sock:/s'
ctf yes $'    "volumes":\n      - "/var/run/docker.sock:/s"'
ctf yes $'    "cap_add":\n      - SYS_ADMIN'
ctf yes $'    "security_opt":\n      - "seccomp=unconfined"'
ctf yes $'    volumes:\n      - "type": bind\n        "source": /var/run/docker.sock\n        "target": /s'
ctf yes $'    "volumes":\n      - \'type\': bind\n        source: /run/docker.sock'
ctf no  $'    "volumes":\n      - "type": volume\n        "source": data\n        "target": /d'
ctf no  $'    "volumes":\n      - "/data:/d"'
ctk4() { ct_case K "$1" deploy/pod.yaml "apiVersion: v1
kind: Pod
spec:
$2"; }
for rg2_kv in '"hostNetwork": true' '"hostPID": true' '"hostIPC": true' "'hostNetwork': yes"; do ctk4 yes "  $rg2_kv"; done
for rg2_kv in '"hostNetwork": false' '"hostPID": false'; do ctk4 no "  $rg2_kv"; done
ctk4 yes '  "volumes":
    - name: s
      "hostPath":
        "path": /var/run/docker.sock'
ctk4 no '  "volumes":
    - name: s
      "hostPath":
        "path": /srv/data'
ctk4 yes '  "containers":
    - name: a
      "securityContext":
        "privileged": true'
ctk4 yes '  containers:
    - name: a
      securityContext:
        "runAsUser": 0'
ctk4 yes '  containers:
    - name: a
      securityContext:
        "runAsNonRoot": false'
ctk4 yes '  containers:
    - name: a
      securityContext:
        "allowPrivilegeEscalation": true'
ctk4 yes '  containers:
    - name: a
      securityContext:
        "capabilities":
          "add": [SYS_ADMIN]'
ctk4 yes '  containers:
    - name: a
      securityContext:
        capabilities:
          "add":
            - "SYS_ADMIN"'
ctk4 no '  containers:
    - name: a
      "securityContext":
        "runAsUser": 10001
        "runAsNonRoot": true
        "allowPrivilegeEscalation": false
        "capabilities":
          "drop": [ALL]'

# 4. Loose candidate accounting: every line that mentions a keyword the check audits is either judged by a rule or
#    reported as not judged, so a construct the parser does not model can never be silently clean.
ct_judge() { # <file> <content> <N> <M>: the accounting record says "could not judge N of M"
  local d out
  d="$(rg_tree)"; printf '%s\n' "$2" | rg_put "$d" "$1"
  out="$(rg_full "$CT" "$d")"
  assert "P-603 accounting: could not judge $3 of $4: $(printf '%s' "$2" | tr '\n' ' ' | cut -c1-80)" \
    "$(printf '%s\n' "$out" | grep -c "^REC:WARN|P-603 Candidates not judged|.*could not judge $3 of $4 ")" "1"
  [[ "$1" == deploy/* ]] && assert "P-603 accounting: no Compose or Kubernetes PASS is recorded while a candidate was not judged: $(printf '%s' "$2" | tr '\n' ' ' | cut -c1-60)" \
    "$(printf '%s\n' "$out" | grep -cE '^REC:PASS\|P-603 (Compose|Kubernetes)' | tr -d ' ')" "0"
  rm -rf "$d"
}
ct_all_judged() { # <file> <content>: no candidate is left unjudged
  local d out
  d="$(rg_tree)"; printf '%s\n' "$2" | rg_put "$d" "$1"
  out="$(rg_full "$CT" "$d")"
  assert "P-603 accounting: every candidate judged: $(printf '%s' "$2" | tr '\n' ' ' | cut -c1-80)" \
    "$(printf '%s\n' "$out" | grep -c '^REC:WARN|P-603 Candidates not judged')" "0"
  rm -rf "$d"
}
ct_judge deploy/compose.yaml $'services:\n  app:\n    image: x\n    ? privileged\n    : true' 1 1
ct_judge deploy/compose.yaml $'services:\n  app:\n    image: x\n    x-opts:\n      - --privileged' 1 1
ct_judge deploy/compose.yaml $'services:\n  app:\n    image: x\n    devices:\n      - /var/run/docker.sock' 1 1
ct_judge deploy/compose.yaml $'services:\n  app:\n    image: x\n    privileged: false\n    ? hostPID\n    : true\n    cap_add: [NET_RAW]' 1 3
ct_judge deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  ? hostNetwork\n  : true\n  containers: []' 1 1
ct_judge scripts/run.sh $'DOCKER=docker\n$DOCKER run --privileged img' 1 1
ct_judge scripts/run.sh $'DOCKER=docker\nDOCKER run --rm --privileged img' 1 1
# Round 4: a quoted runtime name is the same command word to the shell, so it is read and judged (a finding), where it used to be
# an unrecognised runtime and so only a candidate that was not judged.
ct_case R yes scripts/run.sh $'"docker" run --rm --privileged img'
ct_judge scripts/run.sh $'docker run --rm img\ndocker exec --privileged web sh' 1 2
ct_judge scripts/run.sh $'docker run --rm img\npodman exec --privileged web sh' 1 2
ct_judge ci/job.yml $'steps:\n  - run: docker run --rm img\n  - run: $DOCKER run --privileged img' 1 2
# Judged by a rule, or data on purpose: nothing is reported.
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: x\n    privileged: false\n    cap_add: [NET_RAW]\n    volumes:\n      - /data:/d\n    security_opt:\n      - no-new-privileges:true'
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: ghcr.io/x/privileged:latest\n    command:\n      - docker\n      - run\n      - --privileged\n    labels:\n      - "capabilities=none"'
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: x\n    description: this note mentions privileged\n      and continues onto a second line about hostPath\n    labels: [privileged, capabilities]'
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: x\n    command: |\n      docker run --privileged -v /var/run/docker.sock:/s img\n    # privileged: true is commented out'
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: x\n    environment:\n      MODE: privileged\n    healthcheck:\n      test:\n        - CMD\n        - check-privileged'
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: x\n    volumes:\n      - type: bind\n        source: /var/run/docker.sock\n        target: /s\n      - "/var/run/docker.sock:/t"'
ct_all_judged deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: false\n  containers:\n    - name: a\n      securityContext: {privileged: false, capabilities: {drop: [ALL]}}\n      args: ["--privileged"]'
ct_all_judged scripts/run.sh $'docker run --rm --privileged img\necho "docker run --privileged img"\n# docker run --privileged img\ndocker run -d --name web -p 8080:80 nginx'
ct_all_judged scripts/run.sh $'docker run --rm \\\n  --name x \\\n  --privileged \\\n  img'
# The accounting never hides or replaces a real finding, and the findings survive it.
ct_case C yes deploy/compose.yaml $'services:\n  app:\n    image: x\n    privileged: true\n    ? hostPID\n    : true'
ct_case R yes scripts/run.sh $'docker run --rm --privileged img\n$DOCKER run --rm img'

# ---------------------------------------------------------------------------
# P-603 review round 3
#
# 1. A block scalar (| or >) that is the VALUE of an audited key, or an ITEM under cap_add, security_opt or volumes, is
#    judged line by line; it used to be skipped as data, so `privileged: |-` followed by `true` passed clean.
#    RAN (2026-12-11, Docker 29.9.2, Compose v5.6.1, `docker compose config --format json`):
#      privileged: |- / >-   + true     -> privileged: true          privileged: | / >  + true -> refused ("invalid boolean: true\n")
#      network_mode: >  + host           -> "host\n"                  user: |  + root           -> "root\n"
#      pid: |  + host                    -> "host\n"                  cap_add: [- |  + SYS_ADMIN]  -> ["SYS_ADMIN\n"]
#      security_opt: [- > + seccomp=unconfined] -> ["seccomp=unconfined\n"]
#      volumes: [- | + /var/run/docker.sock:/x] -> a bind mount of /var/run/docker.sock, target "/x\n"
#    A clipped block scalar is refused for a boolean and keeps its newline for a string, so a clip form is a weak
#    setting the runtime may or may not start; it is reported either way, because the file cannot show which.
# ---------------------------------------------------------------------------
ctr3() { ct_case C "$1" deploy/compose.yaml $'services:\n  app:\n    image: x\n'"$2"; }
ctk5() { ct_case K "$1" deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n'"$2"; }
ctr3 yes $'    privileged: |-\n      true'
ctr3 yes $'    privileged: >-\n      true'
ctr3 yes $'    privileged: |+\n      true'
ctr3 yes $'    privileged: |\n      true'
ctr3 yes $'    privileged: >\n      true'
ctr3 yes $'    privileged: |2-\n        true'
ctr3 yes $'    privileged: &a |-\n      true'
ctr3 yes $'    privileged: !!str |-\n      true'
ctr3 yes $'    privileged: |- # a comment\n      true'
ctr3 yes $'    network_mode: >\n      host'
ctr3 yes $'    network_mode: |-\n      host'
ctr3 yes $'    pid: |\n      host'
ctr3 yes $'    ipc: >-\n      host'
ctr3 yes $'    user: |\n      root'
ctr3 yes $'    user: >-\n      0'
ctr3 yes $'    use_api_socket: |-\n      true'
ctr3 yes $'    cap_add:\n      - |\n        SYS_ADMIN'
ctr3 yes $'    cap_add:\n      - >-\n        ALL'
ctr3 yes $'    cap_add:\n      - NET_RAW\n      - |\n        NET_ADMIN'
ctr3 yes $'    cap_add: |\n      SYS_ADMIN'
ctr3 yes $'    security_opt:\n      - >\n        seccomp=unconfined'
ctr3 yes $'    security_opt:\n      - |-\n        no-new-privileges:false'
ctr3 yes $'    volumes:\n      - |\n        /var/run/docker.sock:/x'
ctr3 yes $'    volumes:\n      - >-\n        /run/containerd/containerd.sock:/x'
ctr3 yes $'    volumes:\n      - type: bind\n        source: |-\n          /var/run/docker.sock\n        target: /s'
ctr3 yes $'    volumes:\n      - type: |-\n          bind\n        source: /var/run/docker.sock\n        target: /s'
# Several lines in one scalar: any line that is weak is reported.
ctr3 yes $'    user: |\n      appuser\n      root'
ctr3 yes $'    cap_add:\n      - |\n        NET_RAW\n        SYS_ADMIN'
# What follows the scalar is read as the next key, not swallowed by it.
ctr3 yes $'    privileged: |-\n      false\n    network_mode: host'
ctr3 yes $'    user: |-\n      10001\n    privileged: true'
# Block scalars that hold nothing weak, or that are data, stay quiet.
ctr3 no  $'    privileged: |-\n      false'
ctr3 no  $'    user: |\n      10001'
ctr3 no  $'    network_mode: >-\n      bridge'
ctr3 no  $'    cap_add:\n      - |\n        NET_RAW'
ctr3 no  $'    security_opt:\n      - >\n        no-new-privileges:true'
ctr3 no  $'    volumes:\n      - |\n        /srv/data:/data'
ctr3 no  $'    command: |\n      privileged: true\n      user: root'
ctr3 no  $'    x-notes: |\n      network_mode: host\n      cap_add: SYS_ADMIN'
ctk5 yes $'  hostNetwork: |-\n    true\n  containers: []'
ctk5 yes $'  hostPID: >-\n    true\n  containers: []'
ctk5 yes $'  containers:\n    - name: a\n      securityContext:\n        runAsUser: |\n          0'
ctk5 yes $'  containers:\n    - name: a\n      securityContext:\n        runAsNonRoot: |-\n          false'
ctk5 yes $'  containers:\n    - name: a\n      securityContext:\n        allowPrivilegeEscalation: >-\n          true'
ctk5 yes $'  containers:\n    - name: a\n      securityContext:\n        privileged: |-\n          true'
ctk5 yes $'  volumes:\n    - name: s\n      hostPath:\n        path: |-\n          /var/run/docker.sock'
ctk5 yes $'  containers:\n    - name: a\n      securityContext:\n        capabilities:\n          add: |\n            SYS_ADMIN'
ctk5 no  $'  containers:\n    - name: a\n      securityContext:\n        runAsUser: |\n          10001'
ctk5 no  $'  containers:\n    - name: a\n      securityContext:\n        privileged: |-\n          false'
ctk5 no  $'  containers:\n    - name: a\n      args: |\n        --privileged\n        hostNetwork: true'
# Accounting: a block scalar under an audited key is judged, a block scalar under a data key is data on purpose.
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: x\n    privileged: |-\n      false\n    cap_add:\n      - |\n        NET_RAW\n    volumes:\n      - |\n        /srv:/s'
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: x\n    command: |\n      docker run --privileged img'

# 3. A flow collection that starts on the line after its key is the value of that key. It used to be read with no key at
#    all, so `cap_add:` followed by `[SYS_ADMIN]` on the next line passed clean (Compose v5.6.1 honours it:
#    cap_add: ["SYS_ADMIN"]).
ctr3 yes $'    cap_add:\n      [SYS_ADMIN]'
ctr3 yes $'    cap_add:\n      [ALL]'
ctr3 yes $'    cap_add:\n      [NET_RAW, SYS_PTRACE]'
ctr3 yes $'    cap_add:\n      &c [SYS_ADMIN]'
ctr3 yes $'    cap_add:\n      [\n        SYS_ADMIN,\n      ]'
ctr3 yes $'    security_opt:\n      ["seccomp=unconfined"]'
ctr3 yes $'    security_opt:\n      [no-new-privileges:false]'
ctr3 yes $'    volumes:\n      ["/var/run/docker.sock:/x"]'
ctr3 yes $'    volumes:\n      [{type: bind, source: /var/run/docker.sock, target: /s}]'
ctr3 yes $'    volumes:\n      - /srv:/s\n      - [/var/run/docker.sock:/x]'
ctr3 no  $'    cap_add:\n      [NET_RAW]'
ctr3 no  $'    security_opt:\n      [no-new-privileges:true]'
ctr3 no  $'    volumes:\n      ["/srv:/s"]'
# Data stays data when its flow value is on the next line.
ctr3 no  $'    environment:\n      {privileged: "true", cap_add: SYS_ADMIN}'
ctr3 no  $'    labels:\n      {network_mode: host}'
ctr3 no  $'    command:\n      [docker, run, --privileged]'
ctk5 yes $'  containers:\n    - name: a\n      securityContext:\n        capabilities:\n          add:\n            [SYS_ADMIN]'
ctk5 yes $'  containers:\n    - name: a\n      securityContext:\n        capabilities:\n          { add: [SYS_ADMIN] }'
ctk5 yes $'  containers:\n    - name: a\n      securityContext:\n        { capabilities: { add: [ALL] } }'
ctk5 yes $'  containers:\n    - name: a\n      securityContext:\n        { privileged: true }'
ctk5 yes $'  volumes:\n    - name: s\n      hostPath:\n        { path: /var/run/docker.sock }'
ctk5 yes $'  volumes:\n    - name: s\n      hostPath:\n        { path: /run/containerd/containerd.sock, type: Socket }'
ctk5 no  $'  containers:\n    - name: a\n      securityContext:\n        capabilities:\n          add:\n            [NET_RAW]'
ctk5 no  $'  containers:\n    - name: a\n      securityContext:\n        capabilities:\n          { drop: [ALL] }'
ctk5 no  $'  containers:\n    - name: a\n      securityContext:\n        { privileged: false, runAsUser: 10001 }'
ctk5 no  $'  volumes:\n    - name: d\n      hostPath:\n        { path: /srv/data }'
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: x\n    cap_add:\n      [NET_RAW]\n    volumes:\n      ["/srv:/s"]'
ct_all_judged deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      securityContext:\n        capabilities:\n          { drop: [ALL] }'

# 2. Keys with anchors and tags, the merge key, aliases, and the dismissal of a deeper line as a "continuation".
#    RAN (Compose v5.6.1): `&k privileged: true` and `!!str privileged: true` set privileged; `<<: {privileged: true}` merges
#    it; a scalar alias (`privileged: *p`, `network_mode: *h`), a flow-list alias (`cap_add: *caps`) and a block-sequence
#    alias all resolve to the anchored value. None of these was read, and a deeper line after a key with no value was
#    dismissed as the continuation of a scalar that was never there.
ctr2() { ct_case C "$1" deploy/compose.yaml "services:
  app:
$2"; }
ctr2 yes $'    &k privileged: true'
ctr2 yes $'    !!str privileged: true'
ctr2 yes $'    &k !!str privileged: true'
ctr2 yes $'    !!str &k network_mode: host'
ctr2 yes $'    &k "user": root'
ctr2 yes $'    &k cap_add: [SYS_ADMIN]'
ctr2 yes $'    &k cap_add:\n      - SYS_ADMIN'
ctr2 yes $'    &k security_opt:\n      - seccomp=unconfined'
ctr2 yes $'    &k volumes:\n      - /var/run/docker.sock:/s'
ctr2 yes $'    image: x\n    &k privileged: true'
ctr2 yes $'    image: x\n    !!str pid: host'
ctr2 no  $'    &k privileged: false'
ctr2 no  $'    !!str user: "10001"'
ctk5 yes $'  containers:\n    - name: a\n      securityContext:\n        &k privileged: true'
ctk5 yes $'  containers:\n    - name: a\n      securityContext:\n        !!str runAsUser: 0'
ctk5 no  $'  containers:\n    - name: a\n      securityContext:\n        &k privileged: false'
# The merge key.
ctr2 yes $'    <<: {privileged: true}\n    image: x'
ctr2 yes $'    <<: {cap_add: [SYS_ADMIN]}'
ctr2 yes $'    <<: [{privileged: true}, {user: "10001"}]'
ctr2 yes $'    <<:\n      privileged: true'
ctr2 yes $'    <<:\n      cap_add:\n        - SYS_ADMIN'
ctr2 no  $'    <<: {privileged: false, user: "10001"}\n    image: x'
ct_case C yes deploy/compose.yaml $'x-weak: &weak\n  privileged: true\nservices:\n  app:\n    <<: *weak\n    image: x'
ct_case C yes deploy/compose.yaml $'x-weak: &weak {cap_add: [SYS_ADMIN]}\nservices:\n  app:\n    <<: *weak\n    image: x'
ct_case C no  deploy/compose.yaml $'x-base: &base\n  restart: always\nservices:\n  app:\n    <<: *base\n    image: x'
ct_all_judged deploy/compose.yaml $'x-base: &base\n  restart: always\nservices:\n  app:\n    <<: *base\n    image: x'
# An alias stands for the value it names.
ct_case C yes deploy/compose.yaml $'x-p: &p true\nservices:\n  app:\n    image: x\n    privileged: *p'
ct_case C yes deploy/compose.yaml $'x-h: &h host\nservices:\n  app:\n    image: x\n    network_mode: *h'
ct_case C yes deploy/compose.yaml $'x-h: &h host\nservices:\n  app:\n    image: x\n    pid: *h\n    ipc: *h'
ct_case C yes deploy/compose.yaml $'x-u: &u root\nservices:\n  app:\n    image: x\n    user: *u'
ct_case C yes deploy/compose.yaml $'x-u: &u "0"\nservices:\n  app:\n    image: x\n    user: *u'
ct_case C yes deploy/compose.yaml $'x-caps: &caps [SYS_ADMIN]\nservices:\n  app:\n    image: x\n    cap_add: *caps'
ct_case C yes deploy/compose.yaml $'x-caps: &caps\n  - SYS_ADMIN\nservices:\n  app:\n    image: x\n    cap_add: *caps'
ct_case C yes deploy/compose.yaml $'x-caps: &caps\n- NET_RAW\n- ALL\nservices:\n  app:\n    image: x\n    cap_add: *caps'
ct_case C yes deploy/compose.yaml $'x-sec: &sec ["seccomp=unconfined"]\nservices:\n  app:\n    image: x\n    security_opt: *sec'
ct_case C yes deploy/compose.yaml $'x-v: &v ["/var/run/docker.sock:/s"]\nservices:\n  app:\n    image: x\n    volumes: *v'
ct_case C yes deploy/compose.yaml $'x-v: &v\n  - /var/run/docker.sock:/s\nservices:\n  app:\n    image: x\n    volumes: *v'
ct_case C yes deploy/compose.yaml $'x-c: &c SYS_ADMIN\nservices:\n  app:\n    image: x\n    cap_add:\n      - *c'
ct_case C yes deploy/compose.yaml $'x-c: &c [SYS_ADMIN]\nservices:\n  app:\n    image: x\n    cap_add: [*c]'
ct_case C yes deploy/compose.yaml $'x-p: &p true\nservices:\n  app: {image: x, privileged: *p}'
ct_case C yes deploy/compose.yaml $'services:\n  app:\n    image: x\n    privileged: &p true\n  db:\n    image: y\n    privileged: *p'
ct_case C yes deploy/compose.yaml $'x-vol: &vol {type: bind, source: /var/run/docker.sock, target: /s}\nservices:\n  app:\n    image: x\n    volumes:\n      - *vol'
ct_case C no  deploy/compose.yaml $'x-u: &u "10001"\nservices:\n  app:\n    image: x\n    user: *u'
ct_case C no  deploy/compose.yaml $'x-p: &p false\nservices:\n  app:\n    image: x\n    privileged: *p'
ct_case C no  deploy/compose.yaml $'x-caps: &caps [NET_RAW]\nservices:\n  app:\n    image: x\n    cap_add: *caps'
ct_case C no  deploy/compose.yaml $'x-caps: &caps\n  - NET_RAW\nservices:\n  app:\n    image: x\n    cap_add: *caps'
ct_case K yes deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nx-flag: &t true\nspec:\n  containers:\n    - name: a\n      securityContext:\n        allowPrivilegeEscalation: *t'
ct_case K yes deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nx-uid: &z 0\nspec:\n  containers:\n    - name: a\n      securityContext:\n        runAsUser: *z'
ct_case K no  deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nx-flag: &t false\nspec:\n  containers:\n    - name: a\n      securityContext:\n        allowPrivilegeEscalation: *t'
# An alias this check cannot resolve is reported as unreadable, never judged clean.
ct_unread() { # <expect yes|no> <relative file> <content>: a "Value could not be read" warning
  local d out
  d="$(rg_tree)"; printf '%s\n' "$3" | rg_put "$d" "$2"
  out="$(rg_full "$CT" "$d")"
  assert "P-603 U $1: $(printf '%s' "$3" | tr '\n' ' ' | cut -c1-100)" "$(rg_has "$out" WARN "Value could not be read")" "$1"
  [[ "$1" == yes ]] && assert "P-603 U yes withholds the Compose PASS: $(printf '%s' "$3" | tr '\n' ' ' | cut -c1-60)" \
    "$(printf '%s\n' "$out" | grep -cE '^REC:PASS\|P-603 (Compose|Kubernetes)' | tr -d ' ')" "0"
  rm -rf "$d"
}
ct_unread yes deploy/compose.yaml $'x-b: &b\n  foo: bar\nservices:\n  app:\n    image: x\n    privileged: *b'
ct_unread yes deploy/compose.yaml $'services:\n  app:\n    image: x\n    privileged: *nowhere'
ct_unread yes deploy/compose.yaml $'x-caps: &caps [\n  SYS_ADMIN,\n  NET_RAW\n]\nservices:\n  app:\n    image: x\n    cap_add: *caps'
ct_unread yes deploy/compose.yaml $'x-c: &c\n  - [SYS_ADMIN]\nservices:\n  app:\n    image: x\n    cap_add: *c'
ct_unread no  deploy/compose.yaml $'x-u: &u "10001"\nservices:\n  app:\n    image: x\n    user: *u'
# Continuation: a deeper line is a continuation only of a plain scalar that the key above it actually has.
ct_judge deploy/compose.yaml $'services:\n  app:\n    my key: privileged' 1 1
ct_judge deploy/compose.yaml $'services:\n  app:\n    image: x\n      my key: privileged' 1 1
ct_judge deploy/compose.yaml $'services:\n  app:\n    image: x\n    description:\n      mentions privileged mode' 1 1
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: x\n    description: this note mentions privileged\n      and continues onto a second line about hostPath\n    restart: always'
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: x\n    description: >\n      this folded note mentions privileged\n      and hostPath'

# 5. One list of audited keys. The file selector, the loose candidate accounting and isscalarkey all read the CT_* lists at the
#    top of the check, so a key added there is selected, counted and judged everywhere at once; before, three hand-written
#    lists had drifted apart (security_opt, use_api_socket and the explicit-key forms of user, pid and ipc were in none of
#    the first two, so a file written that way was never opened or never counted).
ct_list() { sed -n "s/^$1=\"\\(.*\\)\"\$/\\1/p" "$CT"; }
ct_keys_all="$(ct_list CT_SCALAR_KEYS) $(ct_list CT_LIST_KEYS) $(ct_list CT_CONTEXT_KEYS)"
assert "P-603 defines each audited key list exactly once" \
  "$(for v in CT_SCALAR_KEYS CT_LIST_KEYS CT_CONTEXT_KEYS CT_SOCKET_WORDS CT_SHORT_KEYS CT_RUNTIMES CT_RUN_FLAGS; do grep -c "^$v=" "$CT" | tr -d ' '; done | tr '\n' ' ')" "1 1 1 1 1 1 1 "
assert "P-603 lists the scalar keys it judges (a list that lost one would silently stop selecting it)" \
  "$(for k in privileged network_mode pid ipc hostNetwork hostPID hostIPC use_api_socket user runAsUser runAsNonRoot allowPrivilegeEscalation cap_add security_opt volumes capabilities securityContext hostPath; do [[ " $ct_keys_all " == *" $k "* ]] || echo "$k"; done | tr '\n' ' ')" ""
assert "P-603 writes no audited key name into the file selector" "$(grep -E '^YAML_FILES=' "$CT" | grep -ciE 'privileged|network_mode|cap_add|security_opt|hostnetwork|runasuser|use_api_socket|docker\.sock')" "0"
assert "P-603 writes no audited key name into isscalarkey" "$(grep -E '^function isscalarkey' "$CT" | grep -ciE 'privileged|network_mode|hostnetwork|runasuser|use_api_socket')" "0"
assert "P-603 writes no audited key name into the loose candidate test" "$(grep -E 'cand = \(tolower' "$CT" | grep -ciE 'privileged|hostpath|docker\.sock|network_mode|securitycontext')" "0"
# Every audited key, written as an explicit key (? key) that no rule reads, is selected, counted and reported as not judged. The
# first loop is the keys this check promises to audit, written out here; the second is whatever the check's own lists hold.
for k in privileged network_mode pid ipc hostNetwork hostPID hostIPC use_api_socket user runAsUser runAsNonRoot allowPrivilegeEscalation cap_add security_opt volumes add capabilities securityContext hostPath; do
  ct_judge deploy/compose.yaml "services:
  app:
    image: x
    ? $k
    : x" 1 1
done
for k in $ct_keys_all; do
  ct_judge deploy/compose.yaml "services:
  app:
    image: x
    ? $k
    : x" 1 1
done
# The same, for one key added to the list in a copy of the check: selection, accounting and judgement follow the one edit.
d="$(rg_tree)"; sed 's/^CT_SCALAR_KEYS="/CT_SCALAR_KEYS="zzcustomkey /' "$CT" > "$d/603-copy.sh"
dd="$(rg_tree)"; printf 'services:\n  app:\n    image: x\n    ? zzcustomkey\n    : x\n' | rg_put "$dd" deploy/compose.yaml
assert "P-603 one new key in CT_SCALAR_KEYS is selected and counted (a copy with zzcustomkey)" \
  "$(rg_full "$d/603-copy.sh" "$dd" | grep -c '^REC:WARN|P-603 Candidates not judged|.*could not judge 1 of 1 ')" "1"
rm -rf "$d" "$dd"
# Anchored, tagged and quoted keys of the short audited names are judged, not skipped.
ctr2 yes $'    &a "pid": host'
ctr2 yes $'    !!str "ipc": host'
ctr2 yes $'    &a user: root'
ctr2 yes $'    &a use_api_socket: true'
ctr2 yes $'    !!str "security_opt":\n      - seccomp=unconfined'
ctr2 no  $'    &a "pid": container:db'
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: myorg/user:1.2\n    note: see pid:1 and ipc:2'
ct_all_judged deploy/compose.yaml $'services:\n  app:\n    image: myorg/user:1.2\n    pid: "container:db"\n    user: "10001"'

# 4. Command lines are accounted per command. One judged docker run on a line used to excuse every other command on it, so
#    `docker run --rm img && $DOCKER run --privileged img` passed with a clean "Container run command" record. Each command
#    (a segment between ; | & || && ( ) and the like) that names a runtime with run or create, or carries a flag that widens a
#    container (--privileged, --cap-add, --security-opt, --use-api-socket, a host namespace, a runtime socket mounted), must be
#    judged on its own, in either order; and the runtimes are one list (CT_RUNTIMES), which includes nerdctl.
ct_judge scripts/run.sh 'docker run --rm img && $DOCKER run --privileged img' 1 1
ct_judge scripts/run.sh '$DOCKER run --privileged img; docker run --rm img' 1 1
ct_judge scripts/run.sh 'docker run --rm img || "$RT" run --privileged img' 1 1
ct_judge scripts/run.sh '"$RT" run --privileged img || docker run --rm img' 1 1
ct_judge scripts/run.sh 'docker run --rm img | $DOCKER run --cap-add=SYS_ADMIN img' 1 1
ct_judge scripts/run.sh 'docker run --rm img && docker exec --privileged web sh' 1 1
ct_judge scripts/run.sh 'podman run --rm img; podman exec --privileged web sh' 1 1
ct_judge scripts/run.sh $'docker run --rm img && \\\n  $DOCKER run --privileged img' 1 1
ct_judge scripts/run.sh $'$DOCKER run --privileged img && \\\n  docker run --rm img' 1 1
ct_judge scripts/run.sh 'sudo docker run --rm img && sudo "$RT" run --security-opt seccomp=unconfined img' 1 1
ct_judge scripts/run.sh 'docker run --rm img; `$DOCKER run --privileged img`' 1 1
ct_judge scripts/run.sh 'echo start && $RT run --privileged img' 1 1
# A command that names no recognised runtime but carries one of the flags is a candidate too.
ct_judge scripts/run.sh 'docker run --rm img; $RT run --pid=host img' 1 1
ct_judge scripts/run.sh $'docker run --rm img\n$RT run --privileged img' 1 2
ct_judge scripts/run.sh '$RT run --privileged img' 1 1
ct_judge scripts/run.sh '$RT run --cap-add=SYS_ADMIN img' 1 1
ct_judge scripts/run.sh '$RT run --cap-add SYS_ADMIN img' 1 1
ct_judge scripts/run.sh '$RT run --security-opt seccomp=unconfined img' 1 1
ct_judge scripts/run.sh '$RT run --use-api-socket img' 1 1
ct_judge scripts/run.sh '$RT run --pid=host img' 1 1
ct_judge scripts/run.sh '$RT run --pid host img' 1 1
ct_judge scripts/run.sh '$RT run --network host img' 1 1
ct_judge scripts/run.sh '$RT run --net=host img' 1 1
ct_judge scripts/run.sh '$RT run -v /var/run/docker.sock:/s img' 1 1
ct_judge scripts/run.sh '$RT run -v/var/run/docker.sock:/s img' 1 1
ct_judge scripts/run.sh '$RT run --volume=/run/podman/podman.sock:/s img' 1 1
ct_judge scripts/run.sh '$RT run --mount type=bind,source=/run/containerd/containerd.sock,target=/s img' 1 1
ct_judge Makefile $'deploy:\n\t$(RT) run --privileged img' 1 1
ct_judge ci/job.yml $'steps:\n  - run: |\n      $RT run --privileged img' 1 1
# Every command judged: nothing is reported, whatever sits between them.
ct_all_judged scripts/run.sh 'docker run --rm img && docker run --rm img2'
ct_all_judged scripts/run.sh 'docker run --rm img; podman run --rm img2'
ct_all_judged scripts/run.sh 'docker run --rm img && echo done'
ct_all_judged scripts/run.sh 'docker run --rm img | tee out.log'
ct_all_judged scripts/run.sh 'docker build -t x . && docker run --rm x'
ct_all_judged scripts/run.sh 'echo "--privileged is dangerous"; docker run --rm img'
ct_all_judged scripts/run.sh $'docker run --rm img \\\n  && docker run --rm img2'
ct_all_judged scripts/run.sh 'docker run --rm --cap-drop=ALL --security-opt no-new-privileges:true img'
ct_all_judged scripts/run.sh $'printf "%s\\n" "$RT run --privileged img"\ndocker run --rm img'
ct_all_judged scripts/run.sh 'docker run --rm img --privileged'
ct_all_judged scripts/run.sh $'chmod 660 /var/run/docker.sock\ndocker run --rm img'
# A finding in either command is still a finding, in either order.
ct_case R yes scripts/run.sh 'docker run --rm img && docker run --privileged img'
ct_case R yes scripts/run.sh 'docker run --privileged img && docker run --rm img'
ct_case R yes scripts/run.sh 'docker run --rm img; docker run --user 0 img'
ct_case R yes scripts/run.sh 'docker run --rm img; podman run --network host img'
# nerdctl is a runtime: its run and create are read like docker's, and an option the table does not know is unreadable.
ct_case R yes scripts/run.sh 'nerdctl run --privileged img'
ct_case R yes scripts/run.sh 'sudo nerdctl run --user root img'
ct_case R yes scripts/run.sh 'nerdctl run -v /var/run/docker.sock:/s img'
ct_case R yes scripts/run.sh 'nerdctl container run --privileged img'
ct_case R no  scripts/run.sh 'nerdctl run --rm img'
ct_case U yes scripts/run.sh 'nerdctl run --ipfs-address x img'
ct_all_judged scripts/run.sh 'nerdctl run --rm img'
ct_all_judged scripts/run.sh 'docker run --rm img && nerdctl run --rm img2'
ct_case R yes scripts/run.sh '"nerdctl" run --rm --privileged img'   # round 4: read as the runtime it is, so a finding rather than "not judged"

# 6. The category, not the examples: every audited key against every way YAML lets it be written. A cell must end in a finding;
#    the explicit-key form (? key) is the one this reader does not model, so there it must end in "not judged" (never a PASS).
nl=$'\n'
ct_notclean() { # <file> <content>: not a clean pass; a finding, an unreadable value or a candidate not judged
  local d out bad
  d="$(rg_tree)"; printf '%s\n' "$2" | rg_put "$d" "$1"
  out="$(rg_full "$CT" "$d")"
  bad="$(printf '%s\n' "$out" | grep -cE '^REC:PASS\|P-603 (Compose|Kubernetes)')"
  assert "P-603 table, never clean: $(printf '%s' "$2" | tr '\n' ' ' | cut -c1-90)" "$bad" "0"
  rm -rf "$d"
}
# A Compose scalar key with a weak value, in each form.
ct_table_scalar_c() { # <key> <value>
  local k="$1" v="$2" h=$'services:\n  app:\n    image: x\n'
  ct_case C yes deploy/compose.yaml "$h    $k: $v"
  ct_case C yes deploy/compose.yaml "$h    \"$k\": $v"
  ct_case C yes deploy/compose.yaml "$h    '$k': $v"
  ct_case C yes deploy/compose.yaml "$h    &a $k: $v"
  ct_case C yes deploy/compose.yaml "$h    !!str $k: $v"
  ct_case C yes deploy/compose.yaml "$h    $k: \"$v\""
  ct_case C yes deploy/compose.yaml "$h    $k: &q $v"
  ct_case C yes deploy/compose.yaml "$h    $k:${nl}      $v"
  ct_case C yes deploy/compose.yaml "$h    $k: |-${nl}      $v"
  ct_case C yes deploy/compose.yaml "$h    $k: >-${nl}      $v"
  ct_case C yes deploy/compose.yaml "services:${nl}  app: {image: x, $k: $v}"
  ct_case C yes deploy/compose.yaml "$h    <<: {$k: $v}"
  ct_case C yes deploy/compose.yaml "x-v: &v $v${nl}services:${nl}  app:${nl}    image: x${nl}    $k: *v"
  ct_notclean deploy/compose.yaml "$h    ? $k${nl}    : $v"
}
ct_table_scalar_c privileged true
ct_table_scalar_c network_mode host
ct_table_scalar_c pid host
ct_table_scalar_c ipc host
ct_table_scalar_c use_api_socket true
ct_table_scalar_c user root
# A Kubernetes scalar key with a weak value, pod-level and container-level.
ct_table_scalar_k() { # <key> <value> <pod|ctr>
  local k="$1" v="$2" h ind
  if [[ "$3" == pod ]]; then h=$'apiVersion: v1\nkind: Pod\nspec:\n'; ind="  "; else h=$'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      securityContext:\n'; ind="        "; fi
  ct_case K yes deploy/pod.yaml "$h$ind$k: $v"
  ct_case K yes deploy/pod.yaml "$h$ind\"$k\": $v"
  ct_case K yes deploy/pod.yaml "$h$ind&a $k: $v"
  ct_case K yes deploy/pod.yaml "$h$ind!!str $k: $v"
  ct_case K yes deploy/pod.yaml "$h$ind$k: |-${nl}$ind  $v"
  ct_case K yes deploy/pod.yaml "$h$ind$k: >-${nl}$ind  $v"
  ct_case K yes deploy/pod.yaml "$h$ind$k:${nl}$ind  $v"
  ct_case K yes deploy/pod.yaml "$h$ind<<: {$k: $v}"
  ct_case K yes deploy/pod.yaml "x-v: &v $v${nl}$h$ind$k: *v"
  ct_notclean deploy/pod.yaml "$h$ind? $k${nl}$ind: $v"
}
ct_table_scalar_k hostNetwork true pod
ct_table_scalar_k hostPID true pod
ct_table_scalar_k hostIPC true pod
ct_table_scalar_k privileged true ctr
ct_table_scalar_k runAsUser 0 ctr
ct_table_scalar_k runAsNonRoot false ctr
ct_table_scalar_k allowPrivilegeEscalation true ctr
# A Compose list key holding a weak entry, in each form.
ct_table_list_c() { # <key> <value>
  local k="$1" v="$2" h=$'services:\n  app:\n    image: x\n'
  ct_case C yes deploy/compose.yaml "$h    $k:${nl}      - $v"
  ct_case C yes deploy/compose.yaml "$h    $k:${nl}    - $v"
  ct_case C yes deploy/compose.yaml "$h    $k: [\"$v\"]"
  ct_case C yes deploy/compose.yaml "$h    $k:${nl}      [\"$v\"]"
  ct_case C yes deploy/compose.yaml "$h    \"$k\":${nl}      - $v"
  ct_case C yes deploy/compose.yaml "$h    &a $k:${nl}      - $v"
  ct_case C yes deploy/compose.yaml "$h    !!str $k:${nl}      - $v"
  ct_case C yes deploy/compose.yaml "$h    $k:${nl}      - |-${nl}        $v"
  ct_case C yes deploy/compose.yaml "$h    $k:${nl}      - \"$v\""
  ct_case C yes deploy/compose.yaml "x-l: &l [\"$v\"]${nl}services:${nl}  app:${nl}    image: x${nl}    $k: *l"
  ct_case C yes deploy/compose.yaml "x-l: &l${nl}  - $v${nl}services:${nl}  app:${nl}    image: x${nl}    $k: *l"
  ct_case C yes deploy/compose.yaml "services:${nl}  app: {image: x, $k: [\"$v\"]}"
  ct_case C yes deploy/compose.yaml "$h    <<: {$k: [\"$v\"]}"
  ct_notclean deploy/compose.yaml "$h    ? $k${nl}    : [\"$v\"]"
}
ct_table_list_c cap_add SYS_ADMIN
ct_table_list_c cap_add ALL
ct_table_list_c security_opt seccomp=unconfined
ct_table_list_c security_opt apparmor=unconfined
ct_table_list_c security_opt no-new-privileges:false
ct_table_list_c volumes /var/run/docker.sock:/s
ct_table_list_c volumes /run/containerd/containerd.sock:/s
# The Kubernetes capability list and hostPath, in each form.
ct_table_k8s_lists() {
  local h=$'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      securityContext:\n        capabilities:\n' k v
  for v in SYS_ADMIN ALL NET_ADMIN SYS_PTRACE SYS_MODULE; do
    ct_case K yes deploy/pod.yaml "$h          add:${nl}            - $v"
    ct_case K yes deploy/pod.yaml "$h          add: [$v]"
    ct_case K yes deploy/pod.yaml "$h          add:${nl}            [$v]"
    ct_case K yes deploy/pod.yaml "$h          \"add\": [\"$v\"]"
    ct_case K yes deploy/pod.yaml "$h          &a add: [$v]"
    ct_case K yes deploy/pod.yaml "$h          add:${nl}            - |-${nl}              $v"
    ct_case K yes deploy/pod.yaml "$h          { add: [$v] }"
    ct_case K yes deploy/pod.yaml "x-l: &l [$v]${nl}${h}          add: *l"
  done
  h=$'apiVersion: v1\nkind: Pod\nspec:\n  volumes:\n    - name: s\n'
  for v in /var/run/docker.sock /run/podman/podman.sock /run/containerd/containerd.sock /var/run /run; do
    ct_case K yes deploy/pod.yaml "$h      hostPath:${nl}        path: $v"
    ct_case K yes deploy/pod.yaml "$h      hostPath:${nl}        \"path\": \"$v\""
    ct_case K yes deploy/pod.yaml "$h      hostPath:${nl}        path: |-${nl}          $v"
    ct_case K yes deploy/pod.yaml "$h      hostPath: {path: $v}"
    ct_case K yes deploy/pod.yaml "$h      hostPath:${nl}        {path: $v}"
    ct_case K yes deploy/pod.yaml "$h      &a hostPath:${nl}        path: $v"
  done
}
ct_table_k8s_lists
# Prose that merely contains the words is not a command: a metadata sentence, a help text, a flag with no run, create or runtime.
ct_all_judged scripts/run.sh $'cat <<EOF\ncommands that run code in Dockerfiles, scripts and CI\n  --privileged   show what a privileged container may touch\nEOF\ndocker run --rm img'
ct_all_judged scripts/run.sh $'usage() { echo "options: --privileged --cap-add"; }\ndocker run --rm img'

# ---------------------------------------------------------------------------------------------------------------------------
# Review round 4 (a checklist: the reviewer's findings were raised against intermediate commits, so each was reproduced first
# and only what reproduced was changed). Where a construct needs more modelling to judge, the file is reported, never judged
# clean: a stale parent key at a new sequence item, a --- document boundary, a bare dash that owns the flow collection below
# it, aliases in an item or a list, a merge key in a volume item, a name anchored twice, explicit keys with anchors, tags or
# comments, quoted command words and flags, and every option the audit judges when the runtime is not a name this check knows.
# ---------------------------------------------------------------------------------------------------------------------------
r4_out() { local d out; d="$(rg_tree)"; printf '%s\n' "$2" | rg_put "$d" "$1"; rg_full "$CT" "$d"; rm -rf "$d"; }
r4_rec() { # <yes|no> <label fragment> <file> <content>: a WARN with that label is recorded
  assert "P-603 r4 [$2] $(printf '%s' "$4" | tr '\n' ' ' | cut -c1-90)" "$(rg_has "$(r4_out "$3" "$4")" WARN "$2")" "$1"
}
r4_warn() { # <yes|no> <file> <content>: any WARN at all (a finding, an unreadable value or an unjudged candidate)
  local out n; out="$(r4_out "$2" "$3")"; n=$(printf '%s\n' "$out" | grep -cE '^REC:WARN\|'); if [[ "$n" -gt 0 ]]; then n=yes; else n=no; fi
  assert "P-603 r4 any-warn: $(printf '%s' "$3" | tr '\n' ' ' | cut -c1-90)" "$n" "$1"
}
r4_nl=$'\n'
R4C="services:${r4_nl}  app:${r4_nl}    image: x${r4_nl}"

# A. A new sequence item ends every key the previous item opened; a bare dash owns the flow collection on the line below it; --- ends a document.
r4_rec yes "Compose service" deploy/compose.yaml "${R4C}    volumes:${r4_nl}      - type: bind${r4_nl}        source: ./a${r4_nl}        env:${r4_nl}          x: y${r4_nl}      -${r4_nl}          { type: bind, source: /var/run/docker.sock, target: /s }"
r4_warn no  deploy/compose.yaml "${R4C}    volumes:${r4_nl}      - type: bind${r4_nl}        source: ./a${r4_nl}        env:${r4_nl}          x: y${r4_nl}      -${r4_nl}          { type: bind, source: ./data, target: /s }"
r4_rec yes "Kubernetes pod" deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      args:\n        - x\n    -\n      { name: b, securityContext: { privileged: true } }'
r4_warn no  deploy/pod.yaml $'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      args:\n        - x\n    -\n      { name: b, securityContext: { privileged: false } }'
r4_rec yes "Compose service" deploy/compose.yaml $'command:\n  - x\n---\n  { privileged: true }'
r4_warn no  deploy/compose.yaml $'command:\n  - x\n---\n  { privileged: false }'

# B. Aliases. An alias inside a resolved list is resolved item by item; an alias to a mapping, a merge key in a volume item and a
# name anchored twice cannot be read; any unquoted *name is an alias, and one that cannot be resolved is reported.
r4_rec yes "Compose service" deploy/compose.yaml $'x-c: &cap SYS_ADMIN\nx-l: &caps [*cap, CHOWN]\nservices:\n  app:\n    image: x\n    cap_add: *caps'
r4_warn no  deploy/compose.yaml $'x-c: &cap CHOWN\nx-l: &caps [*cap, KILL]\nservices:\n  app:\n    image: x\n    cap_add: *caps'
r4_rec yes "Compose service" deploy/compose.yaml $'x-c: &cap SYS_ADMIN\nservices:\n  app:\n    image: x\n    cap_add: [*cap]'
r4_rec yes "Value could not be read" deploy/compose.yaml $'x-v: &v {type: bind, source: /var/run/docker.sock, target: /s}\nservices:\n  app:\n    image: x\n    volumes: [*v]'
r4_rec yes "Value could not be read" deploy/compose.yaml $'x-m: &mnt\n  type: bind\n  source: /var/run/docker.sock\nservices:\n  app:\n    image: x\n    volumes:\n      - <<: *mnt\n        target: /s'
r4_rec yes "Value could not be read" deploy/compose.yaml $'x-m: &mnt\n  source: /var/run/docker.sock\nservices:\n  app:\n    image: x\n    volumes:\n      - type: bind\n        <<: *mnt\n        target: /s'
r4_rec yes "Value could not be read" deploy/compose.yaml $'x-a: &p false\nservices:\n  app:\n    image: x\n    environment: [&p true]\n    privileged: *p'
r4_rec yes "Value could not be read" deploy/compose.yaml $'x-a: &p false\nx-b: &p true\nservices:\n  app:\n    image: x\n    privileged: *p'
r4_warn no  deploy/compose.yaml $'x-a: &p false\nservices:\n  app:\n    image: x\n    privileged: *p'
r4_rec yes "Compose service" deploy/compose.yaml $'x-a: &p@q true\nservices:\n  app:\n    image: x\n    privileged: *p@q'
r4_rec yes "Value could not be read" deploy/compose.yaml $'services:\n  app:\n    image: x\n    privileged: *a/b'
r4_rec yes "Value could not be read" deploy/compose.yaml $'services:\n  app:\n    image: x\n    privileged: *nope'

r4_out_selfref="$(r4_out deploy/compose.yaml $'x: &a [*a]\nservices:\n  app:\n    image: x\n    cap_add: *a')"
assert "P-603 r4 an alias that contains itself ends in a bounded read (reported as unreadable, the parser does not run away)" "$(rg_has "$r4_out_selfref" WARN "Value could not be read")$(rg_has "$r4_out_selfref" WARN "Parser coverage")" "yesno"

# C. An explicit key (? key) may carry an anchor, a tag and a comment; each is selected, counted and reported as not judged.
for r4_f in '? &k user' '? user # note' '? !!str pid' '? "ipc"' '? !!str &k user # note' '? &k privileged' '? user'; do
  ct_judge deploy/compose.yaml "${R4C}    $r4_f${r4_nl}    : root" 1 1
done

# D. One list for the runtimes and one for the run flags. A runtime or a flag added to a copy of the check is selected, counted and
# judged at once; an emptied list is a failed parse; every name in CT_RUN_FLAGS has a weak example below and every example is in
# the list, so the list and the judging cannot drift apart unnoticed.
r4_d="$(rg_tree)"; r4_dd="$(rg_tree)"
sed 's/^CT_RUNTIMES="/CT_RUNTIMES="buildah /' "$CT" > "$r4_d/603-rt.sh"
printf 'buildah run --privileged img\n' | rg_put "$r4_dd" scripts/run.sh
assert "P-603 r4 a runtime added to CT_RUNTIMES is read (buildah run --privileged)" "$(rg_has "$(rg_full "$r4_d/603-rt.sh" "$r4_dd")" WARN "Container run command")" "yes"
assert "P-603 r4 ... and without it the same line is not read as a docker run" "$(rg_has "$(rg_full "$CT" "$r4_dd")" WARN "Container run command")" "no"
sed 's/^CT_RUN_FLAGS="/CT_RUN_FLAGS="zzflag /' "$CT" > "$r4_d/603-fl.sh"
printf '$RT run --zzflag img\n' | rg_put "$r4_dd" scripts/run.sh
assert "P-603 r4 a flag added to CT_RUN_FLAGS is selected and counted (a copy with zzflag)" "$(rg_full "$r4_d/603-fl.sh" "$r4_dd" | grep -c '^REC:WARN|P-603 Candidates not judged|.*could not judge 1 of 1 ')" "1"
assert "P-603 r4 ... and without it the line is not selected" "$(rg_full "$CT" "$r4_dd" | grep -c '^REC:WARN')" "0"
sed 's/^CT_RUNTIMES=".*"$/CT_RUNTIMES=""/' "$CT" > "$r4_d/603-empty.sh"
assert "P-603 r4 an emptied CT_RUNTIMES is a failed parse, not a clean file" "$(rg_has "$(rg_full "$r4_d/603-empty.sh" "$r4_dd")" WARN "Parser coverage")" "yes"
rm -rf "$r4_d" "$r4_dd"
r4_ex() { case "$1" in
  privileged) echo '--privileged';; cap-add) echo '--cap-add=ALL';; security-opt) echo '--security-opt seccomp=unconfined';;
  use-api-socket) echo '--use-api-socket';; pid) echo '--pid=host';; ipc) echo '--ipc=host';; net) echo '--net=host';;
  network) echo '--network=host';; userns) echo '--userns=host';; uts) echo '--uts=host';;
  volume) echo '-v /var/run/docker.sock:/s';; mount) echo '--mount type=bind,source=/var/run/docker.sock,target=/s';;
  user) echo '--user root';; read-only) echo '--read-only=false';; *) echo '';; esac; }
r4_list="$(ct_list CT_RUN_FLAGS)"
for r4_f in $r4_list; do
  r4_x="$(r4_ex "$r4_f")"
  assert "P-603 r4 CT_RUN_FLAGS name [$r4_f] has a weak example in this table" "$([[ -n "$r4_x" ]] && echo yes || echo no)" "yes"
  [[ -z "$r4_x" ]] || ct_judge scripts/run.sh "\$RT run $r4_x img" 1 1
done
for r4_f in privileged cap-add security-opt use-api-socket pid ipc net network userns uts volume mount user read-only; do
  case " $r4_list " in *" $r4_f "*) r4_x=yes;; *) r4_x=no;; esac
  assert "P-603 r4 the example table's [$r4_f] is in CT_RUN_FLAGS" "$r4_x" "yes"
done

# E. A quoted command word or flag is the same word to the shell; only quoted free text (it holds white space) is skipped.
r4_rec yes "Container run command" scripts/run.sh '"docker" "run" --privileged x'
r4_rec yes "Container run command" scripts/run.sh "'docker' 'run' --network=host x"
ct_judge scripts/run.sh '$RT run "--privileged" x' 1 1
ct_judge scripts/run.sh '$RT run --network="host" x' 1 1
ct_judge scripts/run.sh '$RT "run" --privileged x' 1 1
ct_judge scripts/run.sh '$RT run -v "/var/run/docker.sock:/s" x' 1 1
r4_warn no scripts/run.sh '$RT run "--privileged mode is off" x'
r4_warn no scripts/run.sh $'echo "docker" "run" --privileged x'

# F. With a runtime this check cannot name, every option the audit judges makes the command a candidate; a value the audit would
# call harmless does not.
for r4_f in '-v/var/run/docker.sock:/s' '-itv/var/run/docker.sock:/s' '-v /var/run/docker.sock:/s' '--volume /var/run/docker.sock:/s' \
  '--volume=/var/run/docker.sock:/s' '--mount type=bind,source=/var/run/docker.sock,target=/s' '--mount=type=bind,src=/run/podman/podman.sock,target=/s' \
  '--user root' '--user=root' '--user 0' '-u root' '-u0' '-u=0' '-itu root' '--read-only=false' '-v /:/host' '-v /var/run:/r' \
  '--security-opt label=disable' '--security-opt systempaths=unconfined' '--cap-add=ALL'; do
  ct_judge scripts/run.sh "\$RT run $r4_f img" 1 1
done
for r4_f in '--user 1000' '-u 1000:1000' '--read-only' '--read-only=true' '-v data:/d' '-v ./x:/d' '-it' '--name web'; do
  r4_warn no scripts/run.sh "\$RT run $r4_f img"
done
r4_warn no scripts/run.sh '# docker run --privileged img'

# G. Per command: a command substitution that ends up after the image is an argument of the container; one before it is not readable.
r4_warn no  scripts/run.sh 'docker run x `echo --privileged`'
r4_warn no  scripts/run.sh 'docker run x --privileged'
r4_rec yes "Command could not be read" scripts/run.sh 'docker run --name a $(echo --privileged) x'
r4_rec yes "Command could not be read" scripts/run.sh 'docker run --name a `echo --privileged` x'
ct_judge scripts/run.sh 'docker run -d a && $RT run --privileged b' 1 1
ct_judge scripts/run.sh 'docker run a `foo` ; $RT run --privileged b' 1 1

# H. The candidate rule: a widening flag with run or create, or a runtime, in any spelling of the runtime.
ct_judge scripts/run.sh '$RUNTIME run --privileged x' 1 1
ct_judge scripts/run.sh '"$ENGINE" run --privileged x' 1 1
ct_judge scripts/run.sh 'docker.exe run --privileged x' 1 1
ct_judge scripts/run.sh '$(which docker) run --privileged x' 1 1
ct_judge scripts/run.sh 'podman.exe create --cap-add SYS_ADMIN x' 1 1
r4_rec yes "Command could not be read" scripts/run.sh 'docker --context c run --privileged x'
r4_rec yes "Command could not be read" scripts/run.sh 'sudo docker -H tcp://h run --privileged x'
r4_warn no scripts/run.sh '$RT --privileged x'

# --- round 5: bare dash items, quoted and continued commands, alias breadth ---------------------------------------------------
# r5_judged <expect yes|no> <relative file> <content>: yes when the check says something about the file (a finding of any kind,
# an unreadable value or command, or a candidate not judged), no when it says nothing and may record its PASS lines.
r5_judged() {
  local d out got=no
  d="$(rg_tree)"; printf '%s\n' "$3" | rg_put "$d" "$2"
  out="$(rg_full "$CT" "$d")"
  for lbl in "Container run command" "Compose service" "Kubernetes pod spec" "could not be read" "Command could not be read" "Value could not be read" "Candidates not judged"; do
    [[ "$(rg_has "$out" WARN "$lbl")" == yes ]] && got=yes
  done
  assert "P-603 r5 $1: $(printf '%s' "$3" | tr '\n' '~' | cut -c1-110)" "$got" "$1"
  rm -rf "$d"
}
# r5_finding <expect yes|no> <relative file> <content>: a finding (never only an unreadable warning).
r5_finding() {
  local d out got=no
  d="$(rg_tree)"; printf '%s\n' "$3" | rg_put "$d" "$2"
  out="$(rg_full "$CT" "$d")"
  for lbl in "Container run command" "Compose service" "Kubernetes pod spec"; do
    [[ "$(rg_has "$out" WARN "$lbl")" == yes ]] && got=yes
  done
  assert "P-603 r5 finding $1: $(printf '%s' "$3" | tr '\n' '~' | cut -c1-110)" "$got" "$1"
  rm -rf "$d"
}

# 1. A bare dash owns the next deeper line, whatever sits after the dash (nothing, a comment, an anchor, a tag).
r5_dash_forms=("" "# why" "&a" "!!str" "&a # why")
for r5_f in "${r5_dash_forms[@]}"; do
  r5_dash="      - $r5_f"
  r5_judged yes deploy/compose.yml "$(printf 'services:\n  web:\n    image: x\n    cap_add:\n%s\n        SYS_ADMIN' "$r5_dash")"
  r5_judged yes deploy/compose.yml "$(printf 'services:\n  web:\n    image: x\n    cap_add:\n%s\n        CAP_NET_ADMIN' "$r5_dash")"
  r5_judged yes deploy/compose.yml "$(printf 'services:\n  web:\n    image: x\n    security_opt:\n%s\n        seccomp=unconfined' "$r5_dash")"
  r5_judged yes deploy/compose.yml "$(printf 'services:\n  web:\n    image: x\n    volumes:\n%s\n        /var/run/docker.sock:/s' "$r5_dash")"
  r5_judged yes deploy/pod.yaml "$(printf 'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      securityContext:\n        capabilities:\n          add:\n            - %s\n                SYS_ADMIN' "$r5_f")"
  r5_finding yes deploy/pod.yaml "$(printf 'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      securityContext:\n        capabilities:\n          add:\n            - %s\n                SYS_ADMIN' "$r5_f")"
  r5_judged no deploy/compose.yml "$(printf 'services:\n  web:\n    image: x\n    cap_add:\n%s\n        CHOWN' "$r5_dash")"
  r5_judged no deploy/compose.yml "$(printf 'services:\n  web:\n    image: x\n    command:\n%s\n        SYS_ADMIN' "$r5_dash")"
  r5_judged no deploy/compose.yml "$(printf 'services:\n  web:\n    image: x\n    environment:\n%s\n        SYS_ADMIN' "$r5_dash")"
done
r5_finding yes deploy/compose.yml $'services:\n  web:\n    image: x\n    cap_add:\n      -\n        SYS_ADMIN'
r5_finding yes deploy/compose.yml $'services:\n  web:\n    image: x\n    security_opt:\n      - # why\n        seccomp=unconfined'
r5_finding yes deploy/compose.yml $'services:\n  web:\n    image: x\n    volumes:\n      - !!str\n        /var/run/docker.sock:/s'
r5_judged yes deploy/compose.yml $'x-cap: &cap SYS_ADMIN\nservices:\n  web:\n    image: x\n    cap_add:\n      -\n        *cap'

# 2. A quoted short flag and a command continued over lines are read on any spelling of the runtime.
r5_rts=('docker' '"$RT"' '$RT' 'sudo docker' 'docker.exe')
r5_flags=('--privileged' '"--privileged"' '-u root' '"-uroot"' '"-u" root' '-v /var/run/docker.sock:/s' '"-v" /var/run/docker.sock:/s')
for r5_rt in "${r5_rts[@]}"; do
  for r5_fl in "${r5_flags[@]}"; do
    r5_judged yes scripts/run.sh "$r5_rt run $r5_fl img"
    r5_judged yes scripts/run.sh "$r5_rt \\"$'\n'"  run $r5_fl img"
    r5_judged yes scripts/run.sh "$r5_rt run \\"$'\n'"  $r5_fl img"
    r5_judged yes scripts/run.sh "$r5_rt run \\"$'\n'"  --name x \\"$'\n'"  $r5_fl \\"$'\n'"  img"
    r5_judged yes scripts/run.sh "$r5_rt \\"$'\n'"  run \\"$'\n'"  $r5_fl \\"$'\n'"  img"
  done
done
r5_judged yes scripts/run.sh $'docker \\\n  --context c \\\n  run --privileged img'
r5_judged no scripts/run.sh $'docker run --rm \\\n  --name x \\\n  img'
r5_judged no scripts/run.sh $'echo start \\\n  && ls'

# 3. Alias breadth is bounded: nested aliases that each list several aliases must not take exponential time.
r5_body='x0: &a0 [SYS_ADMIN]'
for r5_i in 1 2 3 4 5 6 7 8; do r5_p=$((r5_i - 1)); r5_body="$r5_body"$'\n'"x$r5_i: &a$r5_i [*a$r5_p, *a$r5_p, *a$r5_p, *a$r5_p, *a$r5_p, *a$r5_p]"; done
r5_t0=$SECONDS
r5_judged yes deploy/compose.yml "$r5_body"$'\nservices:\n  web:\n    image: x\n    cap_add: *a8'
r5_el=$((SECONDS - r5_t0))
assert "P-603 r5 exponential nested aliases finish in under 5 seconds (took ${r5_el}s)" "$([[ $r5_el -lt 5 ]] && echo yes || echo no)" "yes"
r5_judged yes deploy/compose.yml $'x1: &a [*a, *a]\nservices:\n  web:\n    image: x\n    cap_add: *a'
r5_judged yes deploy/compose.yml $'x0: &b [*b, *b, *b, *b, *b, *b, *b]\nservices:\n  web:\n    image: x\n    cap_add: [*b]'

# 4. Behaviour that was already right, pinned.
r5_finding yes deploy/compose.yml $'services:\n  web:\n    image: x\n    ---\n    privileged: true'
r5_judged yes deploy/compose.yml $'x-v: &v\n  type: bind\n  source: /var/run/docker.sock\nservices:\n  web:\n    image: x\n    volumes:\n      - <<: *v\n        target: /s'
r5_judged yes deploy/compose.yml $'x1: &a:x [SYS_ADMIN]\nx2: &a:x [NET_ADMIN]\nservices:\n  web:\n    image: x\n    cap_add: *a:x'

# --- round 6: a comment with a colon after a bare dash, a property alone on its own line, a CRLF continuation ----------------
# 1. The value line after a bare dash is read without its trailing comment and without looking inside quotes, so a colon in a
#    comment or in a quoted scalar does not make it a mapping key.
r6_hdr=$'services:\n  web:\n    image: x\n'
for r6_v in 'SYS_ADMIN # why: x' '"SYS_ADMIN" # a: b' "'SYS_ADMIN' # note: y" 'SYS_ADMIN #why: x'; do
  r5_judged yes deploy/compose.yml "${r6_hdr}"$'    cap_add:\n      -\n        '"$r6_v"
  r5_judged yes deploy/compose.yml "${r6_hdr}"$'    cap_add:\n      - # first\n        '"$r6_v"
done
r5_judged yes deploy/compose.yml "${r6_hdr}"$'    security_opt:\n      -\n        seccomp=unconfined # see: the policy'
r5_judged yes deploy/compose.yml "${r6_hdr}"$'    volumes:\n      -\n        "/var/run/docker.sock:/s" # mount: engine'
r5_judged no  deploy/compose.yml "${r6_hdr}"$'    cap_add:\n      -\n        CHOWN # why: x'
r5_judged no  deploy/compose.yml "${r6_hdr}"$'    cap_add:\n      -\n        "CHOWN" # a: b'
r5_judged yes deploy/compose.yml "${r6_hdr}"$'    volumes:\n      -\n        type: bind\n        source: /var/run/docker.sock\n        target: /s'
r5_judged yes deploy/compose.yml "${r6_hdr}"$'    volumes:\n      -\n        "type": bind\n        "source": /var/run/docker.sock\n        "target": /s'
# 2. Node properties on a line of their own keep the dash pending: the value is the next deeper line, and an anchor given
#    that way cannot be resolved.
r5_judged yes deploy/compose.yml "${r6_hdr}"$'    cap_add:\n      -\n        &a\n        SYS_ADMIN'
r5_judged yes deploy/compose.yml "${r6_hdr}"$'    cap_add:\n      -\n        !!str\n        SYS_ADMIN'
r5_judged yes deploy/compose.yml "${r6_hdr}"$'    cap_add:\n      - &a\n        !!str\n        SYS_ADMIN'
r5_judged yes deploy/compose.yml "${r6_hdr}"$'    cap_add:\n      -\n        &a # why\n        SYS_ADMIN'
r5_judged yes deploy/compose.yml "${r6_hdr}"$'    cap_add:\n      -\n        &a\n        !!str\n        # c\n        SYS_ADMIN'
r5_judged yes deploy/compose.yml "${r6_hdr}"$'    security_opt:\n      -\n        &a\n        seccomp=unconfined'
r5_judged no  deploy/compose.yml "${r6_hdr}"$'    cap_add:\n      -\n        &a\n        CHOWN'
r5_judged yes deploy/compose.yml $'services:\n  web:\n    image: x\n    cap_add:\n      -\n        &a\n        SYS_ADMIN\n  db:\n    image: y\n    cap_add: [*a]'
# 3. A command continued over lines in a file with CRLF line endings is read like the same file with LF.
for r6_rt in 'docker' '"$RT"' 'sudo docker'; do
  r5_judged yes scripts/run.sh "$r6_rt \\"$'\r\n'"  run \\"$'\r\n'"  --privileged \\"$'\r\n'"  img"$'\r'
  r5_judged yes scripts/run.sh "$r6_rt \\"$'\r\n'"  run \\"$'\r\n'"  -u root img"$'\r'
  r5_judged yes scripts/run.sh "$r6_rt run \\"$'\r\n'"  --privileged \\"$'\r\n'"  img"$'\r'
  r5_judged no  scripts/run.sh "$r6_rt \\"$'\r\n'"  run \\"$'\r\n'"  --rm \\"$'\r\n'"  img"$'\r'
done
