# shellcheck shell=bash
###############################################################################
# tests/lib/test_rings_ssh_sysctl.sh — P-600 SSH Daemon Baseline and P-601 Kernel
# Hardening Parameters, measured against the Security Rings Cookbook (written
# 2026-12-10), chapter 6 "Ring 4: host and workload", recipes 1 and 2.
#
# The cookbook's quoted baseline files are the clean fixtures (testdata/rings-ssh-clean,
# testdata/rings-sysctl-clean) and each setting is weakened one line at a time, requiring
# exactly that finding, as the cookbook's own mutant tests do.
#
# Cookbook statements about sshd that were re-checked here against the real daemon
# (RAN, OpenSSH_10.0p2 Debian-7+deb13u4 in a debian:stable-slim container, `sshd -T -f`,
# with `-C` connection specs for Match):
#   RAN  the first value of a keyword wins, in one file and across drop-ins; which file is
#        read first depends on where the Include line sits in the main file
#   RAN  AllowUsers lines accumulate across lines and files (alice, then the drop-in's, then bob)
#   RAN  a Match block applies to the connections it matches and its value OVERRIDES an earlier
#        global value; among matching blocks the first wins; a Match in the main file swallows
#        the lines after it; a Match in an included file ends with that file, so the main
#        file's later line stays global
#   RAN  CORRECTION to the brief, not the cookbook's table: `Match all` is not "global" for
#        precedence: global no then Match all yes gives yes, global yes then Match all no gives
#        no. A hardened Match all value therefore makes an earlier weak global line dead, and a
#        weak one is a real weakening. P-600 models exactly that.
#   RAN  keywords and values are case-insensitive; Keyword=value and Keyword = value are read;
#        a trailing " # comment" is dropped; quoted values are accepted
#   RAN  only yes and no are flag values: `true` and `1` are refused ("unsupported option") and
#        sshd will not start, so they are not a weak value to report
#   RAN  ChallengeResponseAuthentication and KbdInteractiveAuthentication share one value
#        (the first of the two wins)
#   RAN  LoginGraceTime accepts 20, 20s, 1m, 2m, 0 (unlimited) and 1h (60, 120, 0, 3600 seconds)
#   RAN  `Ciphers +3des-cbc` puts the weak cipher in the effective list
#   NOT RUN  the systemd and nftables statements of the cookbook (other checks' tests);
#            sysctl semantics were not run against a kernel: the cookbook's own run found the
#            keys by `sysctl -n` and the parse rules (later wins, leading -, slash keys) are read
#            from the sysctl.d and sysctl.conf documentation by the cookbook (READ)
###############################################################################

echo "--- Security rings tests: P-600 SSH daemon, P-601 kernel parameters ---"

RG_CHECKS="$ROOT/checks"
RG_FX="$ROOT/testdata"
rg() { ls "$RG_CHECKS"/"$1"-*.sh 2>/dev/null | head -1; }

# rg_full <check_file> <dir>: REC:status|label|message lines, then FND:<finding> lines.
rg_full() {
  _HARNESS_FIXTURE="$2" _HARNESS_CHECK="$1" bash --noprofile --norc <<'RGFULL' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf 'REC:%s|%s|%s\n' "$1" "$2" "$3"; [[ -n "${4:-}" ]] && printf '%s\n' "$4" | sed 's/^/FND:/'; return 0; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
RGFULL
}
rg_has() { if grep -qE "^REC:$2\|[^|]*$3" <<< "$1"; then echo yes; else echo no; fi; }
rg_nrec() { printf '%s\n' "$1" | grep -cE '^REC:(WARN|FAIL)\|' | tr -d ' '; }
rg_msg() { printf '%s\n' "$1" | awk -v st="$2" -v lb="$3" -F'|' '$1 == "REC:" st && index($2, lb) > 0 { print $3 }'; }
# rg_locs <out> <status> <label> <root>: sorted, de-duplicated "path:line" relative to the root, space separated.
rg_locs() {
  printf '%s\n' "$1" | awk -v st="$2" -v lb="$3" -v root="$4/" '
    /^REC:/ { on = (index($0, "REC:" st "|") == 1 && index($0, lb) > 0); next }
    /^FND:/ { if (on) { p = substr($0, 5); if (index(p, root) == 1) p = substr(p, length(root) + 1); print p } }' | LC_ALL=C sort -u | tr '\n' ' '
}
rg_tree() { mktemp -d; }
# rg_exp <loc>...: the expected location list, sorted and space separated like rg_locs.
rg_exp() { printf '%s\n' "$@" | LC_ALL=C sort | tr '\n' ' '; }
rg_put() { mkdir -p "$(dirname "$1/$2")"; cat > "$1/$2"; }
# rg_line <file> <fixed text>: the line number of the first line equal to or starting with the text.
rg_line() { grep -n -F -- "$2" "$1" | head -1 | cut -d: -f1; }

# ---------------------------------------------------------------------------
# Structure: metadata and the two shared helper blocks.
# ---------------------------------------------------------------------------
source "$ROOT/lib/check_metadata.sh"
for n in 600 601; do
  f="$(rg $n)"
  if [[ -n "$f" ]]; then parse_check_metadata "$f"; else META_TAGS=""; META_SEVERITY=""; META_CATEGORY=""; fi
  assert "P-$n carries the security-rings and ring4-host tags" "$([[ ",$META_TAGS," == *,security-rings,* && ",$META_TAGS," == *,ring4-host,* ]] && echo yes || echo no)" "yes"
  assert "P-$n category is infra-scan" "$META_CATEGORY" "infra-scan"
done
f="$(rg 600)"; [[ -n "$f" ]] && parse_check_metadata "$f"; assert "P-600 severity is high" "${META_SEVERITY:-}" "high"
f="$(rg 601)"; [[ -n "$f" ]] && parse_check_metadata "$f"; assert "P-601 severity is medium" "${META_SEVERITY:-}" "medium"

rg_block() { sed -n "/$2:begin/,/$2:end/p" "$1" 2>/dev/null; }
for blk in scan-common fin-parse; do
  ref="$(rg_block "$(rg 580)" $blk | md5 2>/dev/null || rg_block "$(rg 580)" $blk | md5sum)"
  for n in 600 601; do
    got="$(rg_block "$(rg $n)" $blk | md5 2>/dev/null || rg_block "$(rg $n)" $blk | md5sum)"
    assert "P-$n embeds the $blk block byte-identically to P-580's" "$([[ -n "$(rg_block "$(rg $n)" $blk)" && "$got" == "$ref" ]] && echo yes || echo no)" "yes"
  done
done

# Findings are locations only, through the shared formatter; no awk program is built from scanned data.
for n in 600 601; do
  f="$(rg $n)"
  if [[ -n "$f" ]]; then bare="$(grep -E 'record "(WARN|FAIL)"' "$f" | grep -vc '_pq_show' | tr -d ' ' || true)"; else bare=missing; fi
  assert "P-$n: every WARN or FAIL record builds its findings through _pq_show" "$bare" "0"
  interp="$([[ -n "$f" ]] && grep -nE 'awk( -[A-Za-z]+)* "[^"]*[$][{(A-Za-z_]' "$f" | grep -vF 'awk "$AWK_' || true)"
  assert "P-$n: no awk program is interpolated from a variable other than a literal AWK_* program" "${interp:-none}" "none"
  nonlit="$([[ -n "$f" ]] && grep -nE '(^|[^A-Za-z_])AWK_[A-Z_]+=' "$f" | grep -vE "AWK_[A-Z_]+='" || true)"
  assert "P-$n: every AWK_* program is a single-quoted literal" "${nonlit:-none}" "none"
done

# ---------------------------------------------------------------------------
# Fixtures: tracked, bad / clean / empty.
# ---------------------------------------------------------------------------
if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  untracked="$(find "$RG_FX"/rings-ssh-* "$RG_FX"/rings-sysctl-* -type f | while IFS= read -r f; do
    git -C "$ROOT" ls-files --error-unmatch "$f" >/dev/null 2>&1 || printf '%s\n' "$f"
  done | grep -c . || true)"
  assert "every P-600 and P-601 fixture file is tracked by git" "$untracked" "0"
fi

# ---------------------------------------------------------------------------
# P-600 on the fixtures.
# ---------------------------------------------------------------------------
SB="$RG_FX/rings-ssh-bad"
out="$(rg_full "$(rg 600)" "$SB")"
d10="$SB/etc/ssh/sshd_config.d/10-auth.conf"; d20="$SB/etc/ssh/sshd_config.d/20-crypto.conf"; dm="$SB/etc/ssh/sshd_config"
assert "P-600 bad: FAIL names exactly the three open-authentication lines" \
  "$(rg_locs "$out" FAIL "SSH authentication open" "$SB")" \
  "$(rg_exp "etc/ssh/sshd_config.d/10-auth.conf:$(rg_line "$d10" PasswordAuthentication)" "etc/ssh/sshd_config:$(rg_line "$dm" PermitEmptyPasswords)" "etc/ssh/sshd_config:$(rg_line "$dm" PermitRootLogin)")"
assert "P-600 bad: WARN names exactly the nine other weak effective lines" \
  "$(rg_locs "$out" WARN "SSH daemon baseline" "$SB")" \
  "$(rg_exp "etc/ssh/sshd_config.d/10-auth.conf:$(rg_line "$d10" X11Forwarding)" "etc/ssh/sshd_config.d/10-auth.conf:$(rg_line "$d10" AllowAgentForwarding)" "etc/ssh/sshd_config.d/10-auth.conf:$(rg_line "$d10" MaxAuthTries)" "etc/ssh/sshd_config.d/20-crypto.conf:$(rg_line "$d20" Ciphers)" "etc/ssh/sshd_config.d/20-crypto.conf:$(rg_line "$d20" MACs)" "etc/ssh/sshd_config.d/20-crypto.conf:$(rg_line "$d20" LogLevel)" "etc/ssh/sshd_config:$(rg_line "$dm" LoginGraceTime)" "etc/ssh/sshd_config:$(rg_line "$dm" AllowTcpForwarding)" "etc/ssh/sshd_config:$(rg_line "$dm" KbdInteractiveAuthentication)")"
assert "P-600 bad: the Match block is reported at its Match line" \
  "$(rg_locs "$out" WARN "Match block" "$SB")" "etc/ssh/sshd_config:$(rg_line "$dm" 'Match Address') "
assert "P-600 bad: the wildcard AllowUsers entry is reported" \
  "$(rg_locs "$out" WARN "allow-list" "$SB")" "etc/ssh/sshd_config:$(rg_line "$dm" AllowUsers) "
assert "P-600 bad: the tests/ directory is not scanned" "$(printf '%s\n' "$out" | grep -c 'tests/fixtures' | tr -d ' ')" "0"

out="$(rg_full "$(rg 600)" "$RG_FX/rings-ssh-clean")"
assert "P-600 clean: the cookbook baseline and the look-alikes raise no WARN or FAIL" "$(rg_nrec "$out")" "0"
assert "P-600 clean: it passes" "$(rg_has "$out" PASS "P-600")" "yes"
out="$(rg_full "$(rg 600)" "$RG_FX/rings-ssh-empty")"
assert "P-600 empty: SKIP and nothing else" "$(rg_has "$out" SKIP "P-600")$(rg_nrec "$out")" "yes0"

# ---------------------------------------------------------------------------
# P-600 mutants: the cookbook baseline, one line weakened at a time.
# ---------------------------------------------------------------------------
ssh_base() { local d; d="$(rg_tree)"; mkdir -p "$d/etc/ssh/sshd_config.d"; cp "$RG_FX/rings-ssh-clean/etc/ssh/sshd_config.d/"*.conf "$d/etc/ssh/sshd_config.d/"; printf '%s\n' "$d"; }
ssh_mut() { # <status> <label> <key> <new line>
  local d out f ln
  d="$(ssh_base)"; f="$d/etc/ssh/sshd_config.d/90-hardening.conf"
  awk -v key="$3" -v nl="$4" '$1 == key { print nl; next } { print }' "$f" > "$f.new"; mv "$f.new" "$f"
  ln="$(rg_line "$f" "$4")"
  out="$(rg_full "$(rg 600)" "$d")"
  assert "P-600 mutant: '$4' -> $1 at exactly that line" "$(rg_locs "$out" "$1" "$2" "$d")" "etc/ssh/sshd_config.d/90-hardening.conf:$ln "
  assert "P-600 mutant: '$4' raises no other WARN or FAIL" "$(rg_nrec "$out")" "1"
  rm -rf "$d"
}
ssh_mut FAIL "SSH authentication open" PasswordAuthentication "PasswordAuthentication yes"
ssh_mut FAIL "SSH authentication open" PermitEmptyPasswords "PermitEmptyPasswords yes"
ssh_mut FAIL "SSH authentication open" PermitRootLogin "PermitRootLogin yes"
ssh_mut WARN "SSH daemon baseline" PermitRootLogin "PermitRootLogin prohibit-password"
ssh_mut WARN "SSH daemon baseline" PermitRootLogin "PermitRootLogin without-password"
ssh_mut WARN "SSH daemon baseline" KbdInteractiveAuthentication "KbdInteractiveAuthentication yes"
ssh_mut WARN "SSH daemon baseline" X11Forwarding "X11Forwarding yes"
ssh_mut WARN "SSH daemon baseline" AllowAgentForwarding "AllowAgentForwarding yes"
ssh_mut WARN "SSH daemon baseline" AllowTcpForwarding "AllowTcpForwarding yes"
ssh_mut WARN "SSH daemon baseline" AllowTcpForwarding "AllowTcpForwarding all"
ssh_mut WARN "SSH daemon baseline" MaxAuthTries "MaxAuthTries 8"
ssh_mut WARN "SSH daemon baseline" LoginGraceTime "LoginGraceTime 120"
ssh_mut WARN "SSH daemon baseline" LogLevel "LogLevel QUIET"
ssh_mut WARN "SSH daemon baseline" Ciphers "Ciphers chacha20-poly1305@openssh.com,aes128-cbc"
ssh_mut WARN "SSH daemon baseline" Ciphers "Ciphers 3des-cbc"
ssh_mut WARN "SSH daemon baseline" Ciphers "Ciphers arcfour256,aes256-ctr"
ssh_mut WARN "SSH daemon baseline" MACs "MACs hmac-sha2-256-etm@openssh.com,hmac-sha1"
ssh_mut WARN "SSH daemon baseline" MACs "MACs hmac-md5"
ssh_mut WARN "SSH daemon baseline" MACs "MACs hmac-sha1-96-etm@openssh.com"
ssh_mut WARN "SSH daemon baseline" MACs "MACs umac-64@openssh.com"

# Changes that are not weaknesses of the cookbook's baseline: nothing is reported.
ssh_ok() { # <key> <new line>
  local d out f
  d="$(ssh_base)"; f="$d/etc/ssh/sshd_config.d/90-hardening.conf"
  awk -v key="$1" -v nl="$2" '$1 == key { print nl; next } { print }' "$f" > "$f.new"; mv "$f.new" "$f"
  out="$(rg_full "$(rg 600)" "$d")"
  assert "P-600 not a finding: '$2'" "$(rg_nrec "$out")" "0"
  rm -rf "$d"
}
ssh_ok PubkeyAuthentication "PubkeyAuthentication no"
ssh_ok MaxAuthTries "MaxAuthTries 4"
ssh_ok LoginGraceTime "LoginGraceTime 30"
ssh_ok LoginGraceTime "LoginGraceTime 20s"
ssh_ok LogLevel "LogLevel INFO"
ssh_ok LogLevel "LogLevel DEBUG3"
ssh_ok Ciphers "Ciphers +aes256-ctr"
ssh_ok Ciphers "Ciphers -aes128-cbc,3des-cbc"
ssh_ok MACs "MACs -hmac-sha1,hmac-md5"
ssh_ok KexAlgorithms "KexAlgorithms curve25519-sha256"
ssh_ok PermitRootLogin "PermitRootLogin forced-commands-only"
ssh_ok AllowTcpForwarding "AllowTcpForwarding local"
ssh_ok PasswordAuthentication "PasswordAuthentication true"
ssh_ok PasswordAuthentication "PasswordAuthentication 1"

# ---------------------------------------------------------------------------
# P-600 effective-value semantics (every row verified against the real daemon, see the header).
# ---------------------------------------------------------------------------
ssh_run() { # <tree> -> full output
  rg_full "$(rg 600)" "$1"
}
ssh_case() { # <description> <status> <label> <expected locs> -- files given as: relpath <<<content via ssh_files
  :
}
INC='Include /etc/ssh/sshd_config.d/*.conf'

t="$(rg_tree)"; printf 'PasswordAuthentication yes\nPasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config
assert "semantics: yes then no in one file: the first value wins, so it is flagged" "$(rg_locs "$(ssh_run "$t")" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication no\nPasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config
assert "semantics: no then yes in one file: the dead weak line is not flagged" "$(rg_nrec "$(ssh_run "$t")")" "0"; rm -rf "$t"

t="$(rg_tree)"; printf '%s\n' "$INC" | rg_put "$t" etc/ssh/sshd_config
printf 'PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config.d/10-a.conf; printf 'PasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config.d/90-b.conf
assert "semantics: include first, drop-ins yes (10) then no (90): the first drop-in wins" "$(rg_locs "$(ssh_run "$t")" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config.d/10-a.conf:1 "; rm -rf "$t"

t="$(rg_tree)"; printf 'PasswordAuthentication no\n%s\n' "$INC" | rg_put "$t" etc/ssh/sshd_config
printf 'PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config.d/10-a.conf
assert "semantics: a main-file no before the Include beats a drop-in yes" "$(rg_nrec "$(ssh_run "$t")")" "0"; rm -rf "$t"

t="$(rg_tree)"; printf '%s\nPasswordAuthentication no\n' "$INC" | rg_put "$t" etc/ssh/sshd_config
printf 'PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config.d/10-a.conf
assert "semantics: a drop-in yes read at an Include before the main-file no is the effective value" "$(rg_locs "$(ssh_run "$t")" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config.d/10-a.conf:1 "; rm -rf "$t"

t="$(rg_tree)"; printf 'PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config.d/10-a.conf; printf 'PasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config.d/90-b.conf
assert "semantics: drop-ins with no main file are read in byte order, first value wins" "$(rg_locs "$(ssh_run "$t")" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config.d/10-a.conf:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config.d/10-a.conf; printf 'PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config.d/90-b.conf
assert "semantics: the same drop-ins reversed: nothing is flagged" "$(rg_nrec "$(ssh_run "$t")")" "0"; rm -rf "$t"

t="$(rg_tree)"; printf 'PasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config; printf 'PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config.d/10-a.conf
assert "semantics: drop-ins a main file never includes are still judged on their own (intent)" "$(rg_locs "$(ssh_run "$t")" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config.d/10-a.conf:1 "; rm -rf "$t"

# allow-lists accumulate across lines and files, so one wildcard entry admits everyone.
al() { # <description> <expect yes|no> <AllowUsers/AllowGroups line> [<second file line>]
  local t o; t="$(rg_tree)"; printf '%s\nAllowUsers alice\n' "$INC" | rg_put "$t" etc/ssh/sshd_config
  printf '%s\n' "$3" | rg_put "$t" etc/ssh/sshd_config.d/10-x.conf
  o="$(ssh_run "$t")"
  assert "allow-list: $1 -> reported: $2" "$(rg_has "$o" WARN "allow-list")" "$2"
  rm -rf "$t"
}
al "a wildcard entry in a drop-in, after 'alice' in the main file" yes "AllowUsers *"
al "a question-mark-only entry" yes "AllowUsers ?"
al "a user@host wildcard" yes "AllowUsers *@*"
al "a wildcard group" yes "AllowGroups *"
al "alice among others" no "AllowUsers bob carol"
al "a restricted user@host" no "AllowUsers alice@10.0.0.0/8"
al "a name with a wildcard inside it" no "AllowUsers svc-*"
t="$(rg_tree)"; printf 'AllowUsers !root\n' | rg_put "$t" etc/ssh/sshd_config
assert "allow-list: a list of negations only is reported" "$(rg_has "$(ssh_run "$t")" WARN "allow-list")" "yes"; rm -rf "$t"
t="$(rg_tree)"; printf 'AllowUsers !root\nAllowUsers alice\n' | rg_put "$t" etc/ssh/sshd_config
assert "allow-list: negations beside a named user are not reported" "$(rg_has "$(ssh_run "$t")" WARN "allow-list")" "no"; rm -rf "$t"

# Match blocks (RAN: a matching block's value overrides the global one; Match all is not global).
t="$(rg_tree)"; printf 'PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config
o="$(ssh_run "$t")"
assert "Match: a weak value for an address range is reported at the Match line" "$(rg_locs "$o" WARN "Match block" "$t")" "etc/ssh/sshd_config:2 "
assert "Match: the global value is not reported" "$(rg_has "$o" FAIL "SSH authentication open")" "no"
assert "Match: the message names the weakened setting" "$(rg_msg "$o" WARN "Match block" | grep -c passwordauthentication | tr -d ' ')" "1"; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication no\nMatch all\n  PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config
assert "Match all: a weak value overrides a hardened global one and is reported" "$(rg_locs "$(ssh_run "$t")" WARN "Match block" "$t")" "etc/ssh/sshd_config:2 "; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication yes\nMatch all\n  PasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config
assert "Match all: a hardened value overrides an earlier weak global line, which is dead" "$(rg_nrec "$(ssh_run "$t")")" "0"; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication no\nMATCH ALL\n  PermitRootLogin yes\n' | rg_put "$t" etc/ssh/sshd_config
assert "Match all: keyword and criterion case does not matter" "$(rg_locs "$(ssh_run "$t")" WARN "Match block" "$t")" "etc/ssh/sshd_config:2 "; rm -rf "$t"
t="$(rg_tree)"; printf 'Match User nobody\n  AllowTcpForwarding no\nX11Forwarding yes\n' | rg_put "$t" etc/ssh/sshd_config
o="$(ssh_run "$t")"
assert "Match: a line after a Match block belongs to the block (swallowed), so it is a Match finding" "$(rg_locs "$o" WARN "Match block" "$t")" "etc/ssh/sshd_config:1 "
assert "Match: ... and not a global weak value" "$(rg_has "$o" WARN "SSH daemon baseline")" "no"; rm -rf "$t"
t="$(rg_tree)"; printf '%s\nMaxAuthTries 9\n' "$INC" | rg_put "$t" etc/ssh/sshd_config
printf 'Match User nobody\n  X11Forwarding yes\n' | rg_put "$t" etc/ssh/sshd_config.d/10-m.conf
o="$(ssh_run "$t")"
assert "Match in an included file ends with that file: the main file's later line stays global" "$(rg_locs "$o" WARN "SSH daemon baseline" "$t")" "etc/ssh/sshd_config:2 "
assert "Match in an included file: the block's own weak value is a Match finding" "$(rg_locs "$o" WARN "Match block" "$t")" "etc/ssh/sshd_config.d/10-m.conf:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication no\nMatch User backup\n  ForceCommand internal-sftp\n  AllowTcpForwarding no\n' | rg_put "$t" etc/ssh/sshd_config
assert "Match: a block that only restricts reports nothing" "$(rg_nrec "$(ssh_run "$t")")" "0"; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication yes\nMatch User backup\n  PasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config
assert "Match: a weak global value stays flagged when only a Match User block hardens it" "$(rg_locs "$(ssh_run "$t")" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config:1 "; rm -rf "$t"

# Case, quoting, separators, comments (RAN: sshd reads all of them).
form() { # <expect yes|no> <line>
  local t; t="$(rg_tree)"; printf '%s\n' "$2" | rg_put "$t" etc/ssh/sshd_config
  assert "forms: '$(printf '%s' "$2" | tr '\t' '~')' -> FAIL: $1" "$(rg_has "$(ssh_run "$t")" FAIL "SSH authentication open")" "$1"; rm -rf "$t"
}
form yes "permitrootlogin YES"
form yes 'PERMITROOTLOGIN "yes"'
form yes "PermitRootLogin=yes"
form yes "PermitRootLogin = yes"
form yes "PermitRootLogin yes # with a trailing comment"
form yes "   PermitRootLogin   yes   "
form yes "$(printf 'PermitRootLogin\tyes')"
form no  "PermitRootLogin no # yes"
form no  "# PermitRootLogin yes"
form no  "  # PermitRootLogin yes"
form no  "PermitRootLogin true"
form no  "PermitRootLogin yesno"
form no  "XPermitRootLogin yes"
t="$(rg_tree)"; printf 'ChallengeResponseAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config
assert "alias: ChallengeResponseAuthentication yes is the keyboard-interactive setting" "$(rg_has "$(ssh_run "$t")" WARN "SSH daemon baseline")" "yes"; rm -rf "$t"
t="$(rg_tree)"; printf 'ChallengeResponseAuthentication yes\nKbdInteractiveAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config
assert "alias: the first of the two spellings wins (yes then no is yes)" "$(rg_locs "$(ssh_run "$t")" WARN "SSH daemon baseline" "$t")" "etc/ssh/sshd_config:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'KbdInteractiveAuthentication no\nChallengeResponseAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config
assert "alias: no then yes is no" "$(rg_nrec "$(ssh_run "$t")")" "0"; rm -rf "$t"

grace() { # <expect yes|no> <value>
  local t; t="$(rg_tree)"; printf 'LoginGraceTime %s\n' "$2" | rg_put "$t" etc/ssh/sshd_config
  assert "LoginGraceTime $2 -> reported: $1" "$(rg_has "$(ssh_run "$t")" WARN "SSH daemon baseline")" "$1"; rm -rf "$t"
}
for v in 20 20s 30 30s; do grace no "$v"; done
for v in 31 1m 2m 0 1h 120s; do grace yes "$v"; done
grace no "abc"
tries() { local t; t="$(rg_tree)"; printf 'MaxAuthTries %s\n' "$2" | rg_put "$t" etc/ssh/sshd_config
  assert "MaxAuthTries $2 -> reported: $1" "$(rg_has "$(ssh_run "$t")" WARN "SSH daemon baseline")" "$1"; rm -rf "$t"; }
tries no 3; tries no 4; tries yes 5; tries yes 6; tries no x

# ---------------------------------------------------------------------------
# P-600 robustness: hostile names, planted markers, helpers, scale, scan root.
# ---------------------------------------------------------------------------
t="$(rg_tree)"; hostile="a'b\"x|e;touch RGPWNED;|.conf"
printf 'PasswordAuthentication yes\n' | rg_put "$t" "etc/ssh/sshd_config.d/$hostile"
o="$( (cd "$t" && rg_full "$(rg 600)" "$t") )"
assert "P-600 hostile file name: the finding is not lost" "$(rg_has "$o" FAIL "SSH authentication open")" "yes"
assert "P-600 hostile file name: nothing was executed" "$([[ -e "$t/RGPWNED" || -e RGPWNED ]] && echo ran || echo clean)" "clean"; rm -rf "$t"

t="$(rg_tree)"; printf 'PasswordAuthentication yes # RGMARK-SSH\n# RGMARK-SSH\nAllowUsers RGMARK-SSH *\n' | rg_put "$t" etc/ssh/sshd_config
o="$(ssh_run "$t")"
assert "P-600 no scanned text reaches the output (planted marker)" "$(printf '%s\n' "$o" | grep -c RGMARK-SSH | tr -d ' ')" "0"
assert "P-600 ... and the findings are still there" "$(rg_has "$o" FAIL "SSH authentication open")$(rg_has "$o" WARN "allow-list")" "yesyes"; rm -rf "$t"

real_awk="$(command -v awk)"; shim="$(rg_tree)"
printf '#!/bin/sh\ncase "$*" in *"function procfile"*) exit 2;; esac\nexec %s "$@"\n' "$real_awk" > "$shim/awk"; chmod +x "$shim/awk"
for fx in rings-ssh-bad rings-ssh-clean; do
  o="$( ( PATH="$shim:$PATH"; export PATH; rg_full "$(rg 600)" "$RG_FX/$fx" ) )"
  assert "a failing classifier on $fx ends in the Parser coverage WARN" "$(rg_has "$o" WARN "Parser coverage")" "yes"
  assert "a failing classifier on $fx records no PASS and no SKIP" "$(printf '%s\n' "$o" | grep -cE '^REC:(PASS|SKIP)\|' | tr -d ' ')" "0"
done
rm -rf "$shim"
if [[ "$(id -u)" != "0" ]]; then
  t="$(rg_tree)"; printf 'PasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config; chmod 000 "$t/etc/ssh/sshd_config"
  o="$(ssh_run "$t")"
  assert "an unreadable file is a Parser coverage WARN, never a PASS" "$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-600")" "yesno"
  chmod 600 "$t/etc/ssh/sshd_config"; rm -rf "$t"
fi

# A tree whose file list is far over 128 KiB (an environment string that large fails exec with E2BIG).
t="$(rg_tree)"; mkdir -p "$t/etc/ssh/sshd_config.d"
pad="$(printf 'x%.0s' $(seq 1 60))"; i=0
while [[ $i -lt 2600 ]]; do printf 'LogLevel VERBOSE\n' > "$t/etc/ssh/sshd_config.d/$(printf '%05d' $i)-$pad.conf"; i=$((i + 1)); done
printf 'PasswordAuthentication yes\n' > "$t/etc/ssh/sshd_config.d/00000-$pad.conf"
list_bytes="$(find "$t" -type f | wc -c | tr -d ' ')"
o="$(ssh_run "$t")"
assert "P-600 scale: the file list is over 128 KiB" "$([[ "$list_bytes" -gt 131072 ]] && echo yes || echo "no: $list_bytes")" "yes"
assert "P-600 scale: the first drop-in's weak value is still found" "$(rg_locs "$o" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config.d/00000-$pad.conf:1 "
assert "P-600 scale: no parser failure is reported" "$(rg_has "$o" WARN "Parser coverage")" "no"
rm -rf "$t"

# A scan root named like a pruned directory is still scanned.
t="$(rg_tree)"; mkdir -p "$t/vendor"; cp -R "$SB"/. "$t/vendor/"
a="$(rg_full "$(rg 600)" "$SB" | grep -E '^REC:' | sort)"; b="$(rg_full "$(rg 600)" "$t/vendor" | grep -E '^REC:' | sort)"
assert "P-600 a scan root named vendor gives the same records as any other name" "$([[ -n "$a" && "$a" == "$b" ]] && echo yes || echo no)" "yes"; rm -rf "$t"

# ===========================================================================
# P-601 Kernel Hardening Parameters
# ===========================================================================
KB="$RG_FX/rings-sysctl-bad"
out="$(rg_full "$(rg 601)" "$KB")"
w1="$KB/etc/sysctl.d/90-weak.conf"; w2="$KB/deploy/sysctl/legacy.conf"
exp=""; for k in kernel.kptr_restrict kernel.dmesg_restrict kernel.unprivileged_bpf_disabled kernel.yama.ptrace_scope fs.protected_hardlinks fs.protected_symlinks fs.suid_dumpable net.ipv4.conf.all.rp_filter; do exp="$exp etc/sysctl.d/90-weak.conf:$(rg_line "$w1" "$k ")"; done
for k in net.ipv4.conf.all.accept_source_route net.ipv4.ip_forward; do exp="$exp deploy/sysctl/legacy.conf:$(rg_line "$w2" "$k ")"; done
assert "P-601 bad: WARN names exactly the ten weak effective lines" "$(rg_locs "$out" WARN "Kernel hardening" "$KB")" "$(printf '%s\n' $exp | LC_ALL=C sort | tr '\n' ' ')"
assert "P-601 bad: the tests/ directory is not scanned" "$(printf '%s\n' "$out" | grep -c 'tests/fixtures' | tr -d ' ')" "0"
out="$(rg_full "$(rg 601)" "$RG_FX/rings-sysctl-clean")"
assert "P-601 clean: the baseline, later-wins, slash keys, routers and look-alikes raise no WARN or FAIL" "$(rg_nrec "$out")" "0"
assert "P-601 clean: it passes" "$(rg_has "$out" PASS "P-601")" "yes"
out="$(rg_full "$(rg 601)" "$RG_FX/rings-sysctl-empty")"
assert "P-601 empty: SKIP and nothing else" "$(rg_has "$out" SKIP "P-601")$(rg_nrec "$out")" "yes0"

sys_base() { local d; d="$(rg_tree)"; mkdir -p "$d/etc/sysctl.d"; cp "$RG_FX/rings-sysctl-clean/etc/sysctl.d/90-hardening.conf" "$d/etc/sysctl.d/"; printf '%s\n' "$d"; }
sys_mut() { # <key> <new value> <expect yes|no>
  local d f out ln
  d="$(sys_base)"; f="$d/etc/sysctl.d/90-hardening.conf"
  awk -v key="$1" -v nv="$2" '$1 == key { print key " = " nv; next } { print }' "$f" > "$f.new"; mv "$f.new" "$f"
  ln="$(rg_line "$f" "$1 = $2")"; out="$(rg_full "$(rg 601)" "$d")"
  if [[ "$3" == yes ]]; then
    assert "P-601 mutant: $1 = $2 -> exactly that line" "$(rg_locs "$out" WARN "Kernel hardening" "$d")" "etc/sysctl.d/90-hardening.conf:$ln "
    assert "P-601 mutant: $1 = $2 raises nothing else" "$(rg_nrec "$out")" "1"
  else
    assert "P-601 not a finding: $1 = $2" "$(rg_nrec "$out")" "0"
  fi
  rm -rf "$d"
}
sys_mut kernel.kptr_restrict 0 yes
sys_mut kernel.dmesg_restrict 0 yes
sys_mut kernel.unprivileged_bpf_disabled 0 yes
sys_mut kernel.yama.ptrace_scope 0 yes
sys_mut fs.protected_hardlinks 0 yes
sys_mut fs.protected_symlinks 0 yes
sys_mut fs.suid_dumpable 1 yes
sys_mut fs.suid_dumpable 2 yes
sys_mut net.ipv4.conf.all.rp_filter 0 yes
sys_mut net.ipv4.tcp_syncookies 0 yes
sys_mut net.ipv4.conf.all.accept_redirects 1 yes
sys_mut net.ipv4.conf.all.accept_source_route 1 yes
sys_mut net.ipv4.ip_forward 1 yes
sys_mut kernel.kptr_restrict 1 no
sys_mut net.ipv4.conf.all.rp_filter 2 no
sys_mut net.ipv4.tcp_syncookies 2 no
sys_mut fs.suid_dumpable 0 no
sys_mut kernel.dmesg_restrict 1 no

# Later assignment wins; sysctl.conf is applied after sysctl.d; forms.
t="$(rg_tree)"; printf 'kernel.kptr_restrict = 0\n' | rg_put "$t" etc/sysctl.d/01-a.conf; printf 'kernel.kptr_restrict = 2\n' | rg_put "$t" etc/sysctl.d/90-b.conf
assert "sysctl: a weak value replaced by a later file is not flagged" "$(rg_nrec "$(rg_full "$(rg 601)" "$t")")" "0"; rm -rf "$t"
t="$(rg_tree)"; printf 'kernel.kptr_restrict = 2\n' | rg_put "$t" etc/sysctl.d/01-a.conf; printf 'kernel.kptr_restrict = 0\n' | rg_put "$t" etc/sysctl.d/90-b.conf
assert "sysctl: a weak value that replaces a strong one is flagged at the later line" "$(rg_locs "$(rg_full "$(rg 601)" "$t")" WARN "Kernel hardening" "$t")" "etc/sysctl.d/90-b.conf:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'kernel.kptr_restrict = 2\nkernel.kptr_restrict = 0\n' | rg_put "$t" etc/sysctl.d/10-a.conf
assert "sysctl: within one file the later line wins" "$(rg_locs "$(rg_full "$(rg 601)" "$t")" WARN "Kernel hardening" "$t")" "etc/sysctl.d/10-a.conf:2 "; rm -rf "$t"
t="$(rg_tree)"; printf 'kernel.kptr_restrict = 2\n' | rg_put "$t" etc/sysctl.d/10-a.conf; printf 'kernel.kptr_restrict = 0\n' | rg_put "$t" etc/sysctl.conf
assert "sysctl: etc/sysctl.conf is applied after sysctl.d, so its weak value wins" "$(rg_locs "$(rg_full "$(rg 601)" "$t")" WARN "Kernel hardening" "$t")" "etc/sysctl.conf:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'kernel.kptr_restrict = 0\n' | rg_put "$t" etc/sysctl.d/10-a.conf; printf 'kernel.kptr_restrict = 2\n' | rg_put "$t" etc/sysctl.conf
assert "sysctl: a strong etc/sysctl.conf value replaces a weak drop-in" "$(rg_nrec "$(rg_full "$(rg 601)" "$t")")" "0"; rm -rf "$t"

sform() { # <expect yes|no> <line>
  local t; t="$(rg_tree)"; printf '%s\n' "$2" | rg_put "$t" etc/sysctl.d/10-a.conf
  assert "sysctl forms: '$2' -> reported: $1" "$(rg_has "$(rg_full "$(rg 601)" "$t")" WARN "Kernel hardening")" "$1"; rm -rf "$t"
}
sform yes "kernel.kptr_restrict=0"
sform yes "kernel.kptr_restrict   =   0   "
sform yes "kernel/kptr_restrict = 0"
sform yes "-kernel.kptr_restrict = 0"
sform yes "$(printf '\tkernel.kptr_restrict = 0')"
sform no  "# kernel.kptr_restrict = 0"
sform no  "; kernel.kptr_restrict = 0"
sform no  "kernel.kptr_restrict = 2"
sform no  "kernel.some_other_key = 0"
sform no  "net.ipv4.conf.eth0.rp_filter = 0"

# ip_forward = 1 is the point of a router, a gateway, a VPN or a container host.
rt() { # <expect yes|no> <comment or none> <dir>
  local t; t="$(rg_tree)"
  { [[ "$2" == none ]] || printf '# %s\n' "$2"; printf 'net.ipv4.ip_forward = 1\n'; } | rg_put "$t" "$3/sysctl.d/10-fwd.conf"
  assert "ip_forward: comment '$2' in $3 -> reported: $1" "$(rg_has "$(rg_full "$(rg 601)" "$t")" WARN "Kernel hardening")" "$1"; rm -rf "$t"
}
rt yes none etc
rt no  "This host is a router" etc
rt no  "NAT gateway for the office" etc
rt no  "WireGuard VPN endpoint" etc
rt no  "Kubernetes worker" etc
rt no  "container host: needed for docker" etc
rt no  "enable forwarding for the bridge" etc
rt no  none router
rt no  none k8s-node
rt no  none docker-host
rt yes "native mode, generation two, national rules" etc
rt yes "the internal network design" etc

t="$(rg_tree)"; printf 'kernel.kptr_restrict 0\n' | rg_put "$t" etc/sysctl.d/10-a.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "a line with no = is a Parser coverage WARN and never a PASS" "$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-601")" "yesno"; rm -rf "$t"
t="$(rg_tree)"; printf '{%% if router %%}\nnet.ipv4.ip_forward = 1\n{%% endif %%}\nkernel.kptr_restrict = 2\n' | rg_put "$t" etc/sysctl.d/10-a.conf
assert "template control lines are skipped without a parse problem" "$(rg_has "$(rg_full "$(rg 601)" "$t")" WARN "Parser coverage")" "no"; rm -rf "$t"
t="$(rg_tree)"; printf 'kernel.kptr_restrict = 0\n' | rg_put "$t" other/app.conf; printf 'kernel.kptr_restrict = 0\n' | rg_put "$t" etc/sysctl.d/readme.txt
assert "files outside sysctl paths and a non-conf file are not read" "$(rg_has "$(rg_full "$(rg 601)" "$t")" SKIP "P-601")" "yes"; rm -rf "$t"
t="$(rg_tree)"; printf 'ssl_session_timeout = 5m\nworker_processes = 4\n' | rg_put "$t" etc/sysctl.d/10-notsysctl.conf
assert "a conf under sysctl.d with no kernel, net, fs or vm key is not a sysctl file" "$(rg_has "$(rg_full "$(rg 601)" "$t")" SKIP "P-601")" "yes"; rm -rf "$t"

t="$(rg_tree)"; hostile="a'b\"x|e;touch RGPWNED;|.conf"
printf 'kernel.kptr_restrict = 0\n' | rg_put "$t" "etc/sysctl.d/$hostile"
o="$( (cd "$t" && rg_full "$(rg 601)" "$t") )"
assert "P-601 hostile file name: the finding is not lost" "$(rg_has "$o" WARN "Kernel hardening")" "yes"
assert "P-601 hostile file name: nothing was executed" "$([[ -e "$t/RGPWNED" || -e RGPWNED ]] && echo ran || echo clean)" "clean"; rm -rf "$t"

t="$(rg_tree)"; printf '# RGMARK-SYS\nx.secret = RGMARK-SYS\nkernel.kptr_restrict = 0\nkernel.dmesg_restrict = 1\n' | rg_put "$t" etc/sysctl.d/10-a.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 no scanned text reaches the output (planted marker)" "$(printf '%s\n' "$o" | grep -c RGMARK-SYS | tr -d ' ')" "0"
assert "P-601 ... and the finding is still there" "$(rg_has "$o" WARN "Kernel hardening")" "yes"; rm -rf "$t"

real_awk="$(command -v awk)"; shim="$(rg_tree)"
printf '#!/bin/sh\ncase "$*" in *"function procfile"*) exit 2;; esac\nexec %s "$@"\n' "$real_awk" > "$shim/awk"; chmod +x "$shim/awk"
for fx in rings-sysctl-bad rings-sysctl-clean; do
  o="$( ( PATH="$shim:$PATH"; export PATH; rg_full "$(rg 601)" "$RG_FX/$fx" ) )"
  assert "a failing classifier on $fx ends in the Parser coverage WARN" "$(rg_has "$o" WARN "Parser coverage")" "yes"
  assert "a failing classifier on $fx records no PASS and no SKIP" "$(printf '%s\n' "$o" | grep -cE '^REC:(PASS|SKIP)\|' | tr -d ' ')" "0"
done
rm -rf "$shim"

t="$(rg_tree)"; mkdir -p "$t/etc/sysctl.d"; i=0
while [[ $i -lt 2600 ]]; do printf 'kernel.kptr_restrict = 2\n' > "$t/etc/sysctl.d/$(printf '%05d' $i)-$pad.conf"; i=$((i + 1)); done
printf 'kernel.dmesg_restrict = 0\n' > "$t/etc/sysctl.d/99999-$pad.conf"
list_bytes="$(find "$t" -type f | wc -c | tr -d ' ')"
o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 scale: the file list is over 128 KiB" "$([[ "$list_bytes" -gt 131072 ]] && echo yes || echo "no: $list_bytes")" "yes"
assert "P-601 scale: the last file's weak value is still found" "$(rg_locs "$o" WARN "Kernel hardening" "$t")" "etc/sysctl.d/99999-$pad.conf:1 "
assert "P-601 scale: no parser failure is reported" "$(rg_has "$o" WARN "Parser coverage")" "no"; rm -rf "$t"

t="$(rg_tree)"; mkdir -p "$t/vendor"; cp -R "$KB"/. "$t/vendor/"
a="$(rg_full "$(rg 601)" "$KB" | grep -E '^REC:' | sort)"; b="$(rg_full "$(rg 601)" "$t/vendor" | grep -E '^REC:' | sort)"
assert "P-601 a scan root named vendor gives the same records as any other name" "$([[ -n "$a" && "$a" == "$b" ]] && echo yes || echo no)" "yes"; rm -rf "$t"
