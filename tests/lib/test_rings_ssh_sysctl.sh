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
#        sshd will not start, so they are a parse problem and not a weak value to report
#   RAN  ChallengeResponseAuthentication and KbdInteractiveAuthentication share one value
#        (the first of the two wins)
#   RAN  LoginGraceTime accepts 20, 20s, 1m, 2m, 0 (unlimited) and 1h (60, 120, 0, 3600 seconds), and SUMS
#        unit pairs: 10s20s and 15s15 and 0m30s and 0w30 are 30, 10s21s and 15s16 and 1m30 are 31 and 90,
#        030 is 30, 00 is 0; abc, 30x, s30, -5, 1mm, 1.5m, 30seconds, an empty "" and a second argument are refused
#   RAN  argument splitting: 'yes', "yes", y"e"s, "ye"'s' and ='yes' are all yes; "yes #", yes#, "yes"x, yes\ no,
#        \"yes\" and a second argument are refused, as are a missing argument, a comment where the argument
#        belongs and an unterminated quote ("invalid quotes"); a comment sign after a blank ends the line
#   RAN  refused flag values: on, off, 1, true, enabled; refused PermitRootLogin maybe, AllowTcpForwarding
#        sometimes, LogLevel LOUD, MaxAuthTries many, 3.5 and -1; accepted MaxAuthTries +5, 007 (7) and 0
#   RAN  Ciphers and MACs: names are case sensitive (3DES-CBC is refused), empty entries are tolerated (a,,b and a,
#        and ,a read as a), a list that is only commas and a lone + or ^ are refused, two arguments are refused
#   RAN  Match 'all' and Match ALL are Match all; Match all with another criterion, and Match with none, are refused
#   RAN  AllowUsers inside Match User bob replaces the list for bob (allowusers *) and not for alice
#   RAN  Include '/path/*.conf' (single quotes) is an Include
#   RAN  `Ciphers +3des-cbc` puts the weak cipher in the effective list
#   RAN  (review round 3) the keyword is cut by strdelim, where a double quote is a delimiter: "KW" yes, "KW"<TAB>yes,
#        "KW"yes and "KW" "yes" are KW = yes; Permit"RootLogin" is PermitRootLogin; Per"mit"RootLogin, "PermitRoot"Login,
#        "Permit RootLogin", 'KW' yes, "KW"=yes, "KW" = yes and "KW"" yes are refused; "" KW, ""KW and =KW are
#        honoured, "" "" KW and "#KW" are ignored, and so is a line that opens a quote it never closes; a form feed
#        at the end of a line is stripped. 1,256 keyword/separator/quote variants were compared with `sshd -T -f`.
#   RAN  (review round 4, 2026-12-11) all 36 keyword forms of the table below and the per-keyword call sites were replayed
#        against OpenSSH 10.0p2 with `sshd -T -f`: every one agrees with the expectation, except that a line opening a quote
#        it never closes is ignored by sshd (exit 0) and is reported here as a parse problem on purpose (stricter than sshd:
#        a quote hides what follows it, and the file can never be a PASS). ChallengeResponseAuthentication is honoured as
#        KbdInteractiveAuthentication (quoted too). A quoted Match all after a weak global line makes `sshd -T` print the
#        Match value, which is what the check reads (the block applies to everyone).
#   RAN  (review round 3) sysctl precedence, in privileged containers against net.ipv4.conf.{all,default,lo}.rp_filter
#        (systemd-sysctl 257 and 249, procps sysctl 4.0.4 and 4.0.2, 3.3.17, busybox 1.37): an explicit assignment is
#        never overridden by a glob, in either order and across files; globs are unsupported by procps 3.3.17 and
#        busybox; a bare -key keeps a key out of every glob; after an explicit assignment it cancels it under
#        systemd-sysctl and does nothing under procps. 320 random configurations were applied with systemd-sysctl and
#        `sysctl --system` and compared with the check's findings.
#   NOT RUN  the systemd and nftables statements of the cookbook (other checks' tests); a real kernel's own
#            enforcement of the values; systemd before 249, toybox, and loaders that apply sysctl lines in file
#            order (none that was run does). The slash-key, leading-dash and comment rules are still READ from the
#            sysctl.d and sysctl.conf documentation by the cookbook.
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
# sshd refuses `true` and `1` (RAN), so the file does not say what it appears to say: not a weak value, but a parse
# problem (the Parser coverage WARN), never a clean pass.
ssh_refused() { # <line>
  local d out f
  d="$(ssh_base)"; f="$d/etc/ssh/sshd_config.d/90-hardening.conf"
  awk -v key="${1%% *}" -v nl="$1" '$1 == key { print nl; next } { print }' "$f" > "$f.new"; mv "$f.new" "$f"
  out="$(rg_full "$(rg 600)" "$d")"
  assert "P-600 refused value: '$1' is not a weak setting" "$(rg_has "$out" FAIL "SSH authentication open")$(rg_has "$out" WARN "SSH daemon baseline")" "nono"
  assert "P-600 refused value: '$1' is a parse problem, never a pass" "$(rg_has "$out" WARN "Parser coverage")$(rg_has "$out" PASS "P-600")" "yesno"
  rm -rf "$d"
}
ssh_refused "PasswordAuthentication true"
ssh_refused "PasswordAuthentication 1"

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
# P-600 review round 2: sshd argument tokenising, Match allow-lists, the listing status, grace-time sums
# (every accepted and refused form below was fed to the real sshd -T, see the header).
# ===========================================================================
sshq() { # <fail|weak|parse|clean> <description> <sshd_config content, printf %b>
  local t o r e; t="$(rg_tree)"; printf '%b' "$3" | rg_put "$t" etc/ssh/sshd_config; o="$(ssh_run "$t")"; rm -rf "$t"
  case "$1" in
    fail)  r="$(rg_has "$o" FAIL "SSH authentication open")$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-600")"; e="yesnono" ;;
    weak)  r="$(rg_has "$o" WARN "SSH daemon baseline")$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-600")"; e="yesnono" ;;
    parse) r="$(rg_has "$o" FAIL "SSH authentication open")$(rg_has "$o" WARN "SSH daemon baseline")$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-600")"; e="nonoyesno" ;;
    clean) r="$(rg_nrec "$o")$(rg_has "$o" PASS "P-600")"; e="0yes" ;;
  esac
  assert "P-600 $2 -> $1" "$r" "$e"
}
# Quoting: sshd reads single and double quotes, and a quote may sit anywhere inside a word.
sshq fail "single-quoted yes (PermitRootLogin)" "PermitRootLogin 'yes'\n"
sshq fail "single-quoted yes (PasswordAuthentication)" "PasswordAuthentication 'yes'\n"
sshq fail "single-quoted yes (PermitEmptyPasswords)" "PermitEmptyPasswords 'yes'\n"
sshq fail "quotes inside the word" "PermitRootLogin y\"e\"s\n"
sshq fail "two quoted halves of one word" "PermitRootLogin \"ye\"'s'\n"
sshq fail "quoted value after an equals sign" "PermitRootLogin='yes'\n"
sshq fail "quoted value then a real comment" "PermitRootLogin 'yes' # why\n"
sshq fail "quoted value, upper case" "PermitRootLogin 'YES'\n"
sshq weak "single-quoted weak X11Forwarding" "X11Forwarding 'yes'\n"
sshq weak "quoted weak cipher" "Ciphers \"3des-cbc\"\n"
sshq weak "single-quoted weak cipher list with a plus" "Ciphers '+3des-cbc'\n"
sshq weak "quoted weak MAC" "MACs \"hmac-md5\"\n"
sshq weak "quoted weak grace time" "LoginGraceTime '120'\n"
sshq clean "quoted hardened values" "PermitRootLogin 'no'\nPasswordAuthentication \"no\"\nX11Forwarding 'no'\n"
# Arguments sshd refuses: the file does not say what it appears to say, so this is a parse problem, never a pass.
sshq parse "a quoted value that holds a comment sign" "PermitRootLogin \"yes #\"\n"
sshq parse "two arguments, yes then no" "PermitRootLogin yes no\n"
sshq parse "two arguments, no then yes" "PermitRootLogin no yes\n"
sshq parse "no argument" "PermitRootLogin\n"
sshq parse "a comment where the argument should be" "PermitRootLogin # yes\n"
sshq parse "unterminated single quote" "PermitRootLogin 'yes\n"
sshq parse "unterminated double quote" "PermitRootLogin \"yes\n"
sshq parse "text after the closing quote" "PermitRootLogin \"yes\"x\n"
sshq parse "a comment sign inside a word is not a comment" "PermitRootLogin yes#\n"
sshq parse "an escaped blank joins two words" "PermitRootLogin yes\\\\ no\n"
sshq parse "an escaped quote stays part of the value" "PermitRootLogin \\\\\"yes\\\\\"\n"
sshq parse "PermitRootLogin maybe" "PermitRootLogin maybe\n"
sshq parse "PasswordAuthentication on" "PasswordAuthentication on\n"
sshq parse "PasswordAuthentication off" "PasswordAuthentication off\n"
sshq parse "PermitEmptyPasswords 1" "PermitEmptyPasswords 1\n"
sshq parse "X11Forwarding enabled" "X11Forwarding enabled\n"
sshq parse "KbdInteractiveAuthentication 1" "KbdInteractiveAuthentication 1\n"
sshq parse "AllowAgentForwarding true" "AllowAgentForwarding true\n"
sshq parse "AllowTcpForwarding sometimes" "AllowTcpForwarding sometimes\n"
sshq parse "MaxAuthTries many" "MaxAuthTries many\n"
sshq parse "MaxAuthTries 3.5" "MaxAuthTries 3.5\n"
sshq parse "LogLevel LOUD" "LogLevel LOUD\n"
sshq parse "Ciphers that is only commas" "Ciphers ,,\n"
sshq parse "Ciphers that is only a plus" "Ciphers +\n"
sshq parse "Ciphers in upper case (sshd names are case sensitive)" "Ciphers 3DES-CBC\n"
sshq parse "MACs in upper case" "MACs HMAC-MD5\n"
sshq weak "an empty entry between ciphers is tolerated by sshd and the weak cipher is still judged" "Ciphers aes256-ctr,,3des-cbc\n"
sshq weak "a trailing comma after a weak cipher" "Ciphers 3des-cbc,\n"
sshq clean "a trailing comma after a strong cipher" "Ciphers aes256-ctr,\n"
sshq weak "MACs with an empty entry" "MACs hmac-md5,,hmac-sha2-256\n"
sshq weak "MaxAuthTries with a plus sign (sshd accepts it)" "MaxAuthTries +5\n"
sshq clean "MaxAuthTries 0 and a plus sign" "MaxAuthTries +3\nLoginGraceTime 20\n"
sshq weak "MaxAuthTries with leading zeros" "MaxAuthTries 007\n"
sshq parse "MaxAuthTries negative" "MaxAuthTries -1\n"
sshq parse "Match all combined with another criterion is refused by sshd" "Match User x all\n  PasswordAuthentication no\n"
sshq parse "Ciphers split over two arguments" "Ciphers aes256-ctr, 3des-cbc\n"
sshq parse "MACs split over two arguments" "MACs hmac-sha2-256 hmac-md5\n"
sshq parse "a quoted blank-separated list" "Ciphers \"aes256-ctr 3des-cbc\"\n"
t="$(rg_tree)"; printf 'PermitRootLogin true\nPermitRootLogin yes\n' | rg_put "$t" etc/ssh/sshd_config; o="$(ssh_run "$t")"
assert "P-600 a refused line does not hide a later weak one: reported at line 2, and the refusal is reported" "$(rg_locs "$o" FAIL "SSH authentication open" "$t")$(rg_has "$o" WARN "Parser coverage")" "etc/ssh/sshd_config:2 yes"; rm -rf "$t"
t="$(rg_tree)"; printf 'PermitRootLogin no\nPermitRootLogin true\n' | rg_put "$t" etc/ssh/sshd_config; o="$(ssh_run "$t")"
assert "P-600 a hardened line then a refused one: a parse problem, no weak finding, no pass" "$(rg_has "$o" FAIL "SSH authentication open")$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-600")" "noyesno"; rm -rf "$t"
t="$(rg_tree)"; printf 'PermitRootLogin yes no\n' | rg_put "$t" etc/ssh/sshd_config; o="$(ssh_run "$t")"
assert "P-600 a parse problem names the file and line, nothing from it" "$(rg_locs "$o" WARN "Parser coverage" "$t")" "etc/ssh/sshd_config:1 "; rm -rf "$t"

# Allow-lists are tokenised the same way: quotes do not hide a wildcard.
al "a double-quoted wildcard" yes 'AllowUsers "*"'
al "a single-quoted wildcard" yes "AllowUsers '*'"
al "a quoted wildcard among named users" yes "AllowUsers bob '*' carol"
al "a quoted wildcard group" yes "AllowGroups '*'"
al "a wildcard after a comment sign is not an entry" no "AllowUsers bob # *"
al "quoted named users only" no "AllowUsers 'bob' \"carol\""
t="$(rg_tree)"; printf 'AllowUsers\n' | rg_put "$t" etc/ssh/sshd_config; o="$(ssh_run "$t")"
assert "P-600 an AllowUsers line with no argument is a parse problem" "$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-600")" "yesno"; rm -rf "$t"
t="$(rg_tree)"; printf 'AllowUsers "alice\n' | rg_put "$t" etc/ssh/sshd_config; o="$(ssh_run "$t")"
assert "P-600 an AllowUsers line with an unterminated quote is a parse problem" "$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-600")" "yesno"; rm -rf "$t"

# Include and Match arguments go through the same tokeniser.
t="$(rg_tree)"; printf "Include '/etc/ssh/sshd_config.d/*.conf'\nPasswordAuthentication no\n" | rg_put "$t" etc/ssh/sshd_config
printf 'PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config.d/10-a.conf
assert "P-600 a single-quoted Include is still an Include (the drop-in is read first)" "$(rg_locs "$(ssh_run "$t")" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config.d/10-a.conf:1 "; rm -rf "$t"
t="$(rg_tree)"; printf "PasswordAuthentication yes\nMatch 'all'\n  PasswordAuthentication no\n" | rg_put "$t" etc/ssh/sshd_config
assert "P-600 Match 'all' (quoted) is Match all: its hardened value makes the earlier weak global line dead" "$(rg_nrec "$(ssh_run "$t")")" "0"; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication yes\nMatch all extra\n  PasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config; o="$(ssh_run "$t")"
assert "P-600 Match all with another criterion is not Match all: the global weak line stays flagged" "$(rg_locs "$o" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config:1 "
assert "P-600 ... and sshd refuses that Match line, so it is a parse problem too (RAN)" "$(rg_locs "$o" WARN "Parser coverage" "$t")" "etc/ssh/sshd_config:2 "; rm -rf "$t"
t="$(rg_tree)"; printf 'Match\n  PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config; o="$(ssh_run "$t")"
assert "P-600 a Match with no criteria is a parse problem and is not a pass" "$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-600")" "yesno"; rm -rf "$t"

# AllowUsers and AllowGroups inside a Match block: judged with the same any-user predicate, reported at the Match line,
# and kept out of the global accumulation (RAN: a matching block's list replaces the global one for its connections).
mal() { # <description> <expected locs> <sshd_config content, printf %b> [<drop-in content>]
  local t o; t="$(rg_tree)"; printf '%b' "$3" | rg_put "$t" etc/ssh/sshd_config
  [[ -z "${4:-}" ]] || printf '%b' "$4" | rg_put "$t" etc/ssh/sshd_config.d/10-m.conf
  o="$(ssh_run "$t")"
  assert "P-600 Match allow-list: $1" "$(rg_locs "$o" WARN "allow-list" "$t")" "$2"; rm -rf "$t"
}
mal "a wildcard AllowUsers in a Match block is reported at the Match line" "etc/ssh/sshd_config:2 " "AllowUsers alice\nMatch Address 10.0.0.0/8\n  AllowUsers *\n"
mal "a wildcard AllowGroups in a Match block" "etc/ssh/sshd_config:1 " "Match Group staff\n  AllowGroups *\n"
mal "a user@host wildcard in a Match block" "etc/ssh/sshd_config:1 " "Match User bob\n  AllowUsers *@*\n"
mal "a quoted wildcard in a Match block" "etc/ssh/sshd_config:1 " "Match User bob\n  AllowUsers '*'\n"
mal "a wildcard in Match all" "etc/ssh/sshd_config:1 " "Match all\n  AllowUsers *\n"
mal "a block that holds only negations" "etc/ssh/sshd_config:2 " "AllowUsers alice\nMatch User bob\n  AllowUsers !root\n"
mal "a block with a named user is not a finding" "" "AllowUsers alice\nMatch User bob\n  AllowUsers bob\n"
mal "negations beside a named user, on separate lines of one block, are not a finding" "" "Match User bob\n  AllowUsers !root\n  AllowUsers bob\n"
mal "a named user in a block does not rescue a negations-only global list" "etc/ssh/sshd_config:1 " "AllowUsers !root\nMatch User bob\n  AllowUsers bob\n"
mal "a named user in the global list does not rescue a negations-only block" "etc/ssh/sshd_config:2 " "AllowUsers alice\nMatch User bob\n  AllowUsers !root\n"
mal "two blocks: only the offending Match line is reported" "etc/ssh/sshd_config:3 " "Match User a\n  AllowUsers a\nMatch User b\n  AllowUsers *\n"
mal "the block's wildcard is not also reported at its own line" "etc/ssh/sshd_config:2 " "AllowUsers alice\nMatch User b\n  AllowUsers *\n  AllowUsers carol\n"
mal "a wildcard in a Match block of an included file is reported at that file's Match line" "etc/ssh/sshd_config.d/10-m.conf:1 " "Include /etc/ssh/sshd_config.d/*.conf\n" "Match User x\n  AllowUsers *\n"
mal "a Match block in an included file ends with that file: the main file's later wildcard is global" "etc/ssh/sshd_config:2 " "Include /etc/ssh/sshd_config.d/*.conf\nAllowUsers *\n" "Match User x\n  AllowUsers alice\n"
mal "a global wildcard before a Match block is reported at its own line" "etc/ssh/sshd_config:1 " "AllowUsers *\nMatch User b\n  AllowUsers carol\n"

# LoginGraceTime is a sum of number-and-unit pairs (RAN: 10s20s is 30 seconds, 1m30 is 90, a bare number is seconds).
for v in 0m30s 10s20s 15s15 0w30 030 30S 0m0s30; do grace no "$v"; done
for v in 10s21s 15s16 1m30s 1m30 0s 00 1M 1d 0m31s 1w; do grace yes "$v"; done
gracep() { local t o; t="$(rg_tree)"; printf 'LoginGraceTime %s\n' "$1" | rg_put "$t" etc/ssh/sshd_config; o="$(ssh_run "$t")"
  assert "LoginGraceTime '$1' is a parse problem, not a number" "$(rg_has "$o" WARN "SSH daemon baseline")$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-600")" "noyesno"; rm -rf "$t"; }
for v in abc 30x s30 -5 1mm 1.5m m1 "1m m" "30 30" '""' "'30" 30seconds; do gracep "$v"; done
t="$(rg_tree)"; printf 'LoginGraceTime 30\n' | rg_put "$t" etc/ssh/sshd_config
assert "LoginGraceTime 30 is the boundary: not reported" "$(rg_nrec "$(ssh_run "$t")")" "0"; rm -rf "$t"
t="$(rg_tree)"; printf 'LoginGraceTime 31\n' | rg_put "$t" etc/ssh/sshd_config
assert "LoginGraceTime 31 is reported at its line" "$(rg_locs "$(ssh_run "$t")" WARN "SSH daemon baseline" "$t")" "etc/ssh/sshd_config:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'LoginGraceTime 0\n' | rg_put "$t" etc/ssh/sshd_config
assert "LoginGraceTime 0 (unlimited) is reported at its line" "$(rg_locs "$(ssh_run "$t")" WARN "SSH daemon baseline" "$t")" "etc/ssh/sshd_config:1 "; rm -rf "$t"

# A selected file that holds nothing the check judges is never a PASS.
for c in 'Port 22\nSubsystem sftp internal-sftp\n' '# only a comment\n' 'Banner none\nUseDNS no\n'; do
  t="$(rg_tree)"; printf '%b' "$c" | rg_put "$t" etc/ssh/sshd_config; o="$(ssh_run "$t")"
  assert "P-600 a file with no audited setting is not a PASS (a SKIP): $(printf '%b' "$c" | head -1)" "$(rg_has "$o" PASS "P-600")$(rg_has "$o" SKIP "P-600")$(rg_nrec "$o")" "noyes0"; rm -rf "$t"
done

# The file listing is a pipeline of three programs; each exit status counts (find, the path filter, sort).
real_find="$(command -v find)"; shimf="$(rg_tree)"
printf '#!/bin/sh\nexit 1\n' > "$shimf/find"; chmod +x "$shimf/find"
for fx in rings-ssh-bad rings-ssh-clean rings-ssh-empty; do
  o="$( ( PATH="$shimf:$PATH"; export PATH; rg_full "$(rg 600)" "$RG_FX/$fx" ) )"
  assert "P-600 a find that fails with no output on $fx ends in the Parser coverage WARN" "$(rg_has "$o" WARN "Parser coverage")" "yes"
  assert "P-600 a find that fails with no output on $fx records no PASS and no SKIP" "$(printf '%s\n' "$o" | grep -cE '^REC:(PASS|SKIP)\|' | tr -d ' ')" "0"
done
printf '#!/bin/sh\n%s "$@"\nexit 1\n' "$real_find" > "$shimf/find"
for fx in rings-ssh-bad rings-ssh-clean; do
  o="$( ( PATH="$shimf:$PATH"; export PATH; rg_full "$(rg 600)" "$RG_FX/$fx" ) )"
  assert "P-600 a find that lists the files and then fails on $fx ends in the Parser coverage WARN" "$(rg_has "$o" WARN "Parser coverage")" "yes"
  assert "P-600 a find that lists the files and then fails on $fx records no PASS and no SKIP" "$(printf '%s\n' "$o" | grep -cE '^REC:(PASS|SKIP)\|' | tr -d ' ')" "0"
done
o="$( ( PATH="$shimf:$PATH"; export PATH; rg_full "$(rg 600)" "$RG_FX/rings-ssh-bad" ) )"
assert "P-600 a failing find after a full listing still reports what it found" "$(rg_has "$o" FAIL "SSH authentication open")" "yes"
printf '#!/bin/sh\ncat >/dev/null\nexit 2\n' > "$shimf/sort"; chmod +x "$shimf/sort"; rm -f "$shimf/find"
for fx in rings-ssh-clean rings-ssh-empty; do
  o="$( ( PATH="$shimf:$PATH"; export PATH; rg_full "$(rg 600)" "$RG_FX/$fx" ) )"
  assert "P-600 a sort that fails on $fx ends in the Parser coverage WARN" "$(rg_has "$o" WARN "Parser coverage")" "yes"
  assert "P-600 a sort that fails on $fx records no PASS and no SKIP" "$(printf '%s\n' "$o" | grep -cE '^REC:(PASS|SKIP)\|' | tr -d ' ')" "0"
done
rm -rf "$shimf"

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

# ip_forward = 1 is the point of a router, a gateway, a VPN or a container host. A host class is declared either by an
# explicit annotation comment directly above the assignment (preston-check: router|gateway|nat|vpn|k8s|kubernetes|
# docker|container-host) or by a path component that is exactly one of those words. Free comment text is not a
# declaration: a comment that says "no forwarding" or "forward-looking" is not one.
rt() { # <expect yes|no> <comment or none> <dir>
  local t; t="$(rg_tree)"
  { [[ "$2" == none ]] || printf '# %s\n' "$2"; printf 'net.ipv4.ip_forward = 1\n'; } | rg_put "$t" "$3/sysctl.d/10-fwd.conf"
  assert "ip_forward: comment '$2' in $3 -> reported: $1" "$(rg_has "$(rg_full "$(rg 601)" "$t")" WARN "Kernel hardening")" "$1"; rm -rf "$t"
}
rt yes none etc
rt yes "This host is a router" etc
rt yes "NAT gateway for the office" etc
rt yes "WireGuard VPN endpoint" etc
rt yes "Kubernetes worker" etc
rt yes "container host: needed for docker" etc
rt yes "enable forwarding for the bridge" etc
rt yes "no forwarding here" etc
rt yes "forward-looking" etc
rt yes "container" etc
rt yes "native mode, generation two, national rules" etc
rt yes "the internal network design" etc
rt no  "preston-check: router" etc
rt no  "preston-check: gateway" etc
rt no  "preston-check: nat" etc
rt no  "preston-check: vpn" etc
rt no  "preston-check: k8s" etc
rt no  "preston-check: kubernetes" etc
rt no  "preston-check: docker" etc
rt no  "preston-check: container-host" etc
rt no  "preston-check:router" etc
rt yes "note: preston-check: router (this is the edge box)" etc
rt yes "preston-check: router (the edge box)" etc
rt yes "preston-check: router and gateway" etc
rt yes "preston-check: wireguard" etc
rt yes "preston-check: routers" etc
rt yes "preston-check: router-ish" etc
rt yes "Preston-Check: Router" etc
rt yes "preston-check: switch" etc
rt no  none router
rt no  none gateway
rt no  none nat
rt no  none vpn
rt no  none k8s
rt no  none kubernetes
rt no  none docker
rt no  none container-host
rt yes none ROUTER
rt yes none routers
rt yes none k8s-node
rt yes none docker-host
rt yes none my-router
rt yes none nat64
rt yes none vpn-client
rt yes none router-notes

# By file name: the component, minus .conf and a leading NN- ordering prefix, must be exactly the word.
rp() { # <expect yes|no> <relative path>
  local t; t="$(rg_tree)"; printf 'net.ipv4.ip_forward = 1\n' | rg_put "$t" "$2"
  assert "ip_forward: path '$2' -> reported: $1" "$(rg_has "$(rg_full "$(rg 601)" "$t")" WARN "Kernel hardening")" "$1"; rm -rf "$t"
}
rp no  etc/sysctl.d/router.conf
rp no  etc/sysctl.d/90-router.conf
rp no  etc/sysctl.d/90-vpn.conf
rp no  etc/sysctl.d/10-container-host.conf
rp no  hosts/edge-1/router/etc/sysctl.d/10-fwd.conf
rp yes etc/sysctl.d/90-routers.conf
rp yes etc/sysctl.d/90-router-notes.conf
rp yes etc/sysctl.d/router.conf.bak.conf
rp yes etc/sysctl.d/prerouter.conf
rp yes etc/sysctl.d/90-k8s-node.conf

# The annotation must be directly above the assignment, and applies to that assignment only.
t="$(rg_tree)"; printf '# preston-check: router\n\nnet.ipv4.ip_forward = 1\n' | rg_put "$t" etc/sysctl.d/10-a.conf
assert "ip_forward: an annotation separated by a blank line does not count" "$(rg_has "$(rg_full "$(rg 601)" "$t")" WARN "Kernel hardening")" "yes"; rm -rf "$t"
t="$(rg_tree)"; printf '# preston-check: router\nkernel.kptr_restrict = 2\nnet.ipv4.ip_forward = 1\n' | rg_put "$t" etc/sysctl.d/10-a.conf
assert "ip_forward: an annotation is consumed by the assignment directly below it, not the one after" "$(rg_locs "$(rg_full "$(rg 601)" "$t")" WARN "Kernel hardening" "$t")" "etc/sysctl.d/10-a.conf:3 "; rm -rf "$t"
t="$(rg_tree)"; printf '# preston-check: router\n# the edge box\nnet.ipv4.ip_forward = 1\n' | rg_put "$t" etc/sysctl.d/10-a.conf
assert "ip_forward: an annotation in the comment block directly above counts" "$(rg_has "$(rg_full "$(rg 601)" "$t")" WARN "Kernel hardening")" "no"; rm -rf "$t"
t="$(rg_tree)"; printf '# preston-check: router\nnet.ipv4.ip_forward = 0\nnet.ipv4.ip_forward = 1\n' | rg_put "$t" etc/sysctl.d/10-a.conf
assert "ip_forward: the annotation belongs to the first assignment; a later unannotated 1 is reported" "$(rg_locs "$(rg_full "$(rg 601)" "$t")" WARN "Kernel hardening" "$t")" "etc/sysctl.d/10-a.conf:3 "; rm -rf "$t"
# A trailing comment is part of the value to sysctl and the kernel refuses it, so it cannot declare anything.
t="$(rg_tree)"; printf 'net.ipv4.ip_forward = 1 # preston-check: router\n' | rg_put "$t" etc/sysctl.d/10-a.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "ip_forward: a trailing annotation is a parse problem, not a declaration and not a pass" "$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-601")" "yesno"; rm -rf "$t"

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

# ===========================================================================
# P-601 review round 2: glob keys, value syntax, the listing status, files with nothing judged
# ===========================================================================
syst() { # <description> <expected WARN locs> <content, printf %b> [<relative path>]; leaves the output in SYST_OUT
  local t; t="$(rg_tree)"; printf '%b' "$3" | rg_put "$t" "${4:-etc/sysctl.d/10-a.conf}"
  SYST_OUT="$(rg_full "$(rg 601)" "$t")"
  assert "P-601 $1" "$(rg_locs "$SYST_OUT" WARN "Kernel hardening" "$t")" "$2"; rm -rf "$t"
}
# syskeys <description> <expected key list, space separated, sorted>: the keys named in the last syst message
syskeys() { assert "P-601 $1" "$(rg_msg "$SYST_OUT" WARN "Kernel hardening" | sed 's/.*(\(.*\)).*/\1/')" "$2"; }
F1="etc/sysctl.d/10-a.conf:1 "; F2="etc/sysctl.d/10-a.conf:2 "; F3="etc/sysctl.d/10-a.conf:3 "
RP_ALL="net.ipv4.conf.all.rp_filter"; RP_DEF="net.ipv4.conf.default.rp_filter"

syst "a glob key weakens every audited key it names, at the glob's line" "$F1" "net.ipv4.conf.*.rp_filter = 0\n"
syskeys "... and the message names both keys" "$RP_ALL $RP_DEF"
syst "the slash form of a glob key" "$F1" "net/ipv4/conf/*/rp_filter = 0\n"
syskeys "... names both keys" "$RP_ALL $RP_DEF"
syst "? matches exactly one character" "$F1" "net.ipv4.conf.?ll.rp_filter = 0\n"
syskeys "... only all" "$RP_ALL"
syst "a partial glob a* matches all and not default" "$F1" "net.ipv4.conf.a*.rp_filter = 0\n"
syskeys "... only all" "$RP_ALL"
syst "?? does not match a three-letter name" "" "net.ipv4.conf.??.rp_filter = 0\n"
syst "a glob that sets the safe value is not a finding" "" "net.ipv4.conf.*.rp_filter = 1\n"
syst "a glob over accept_redirects = 1" "$F1" "net.ipv4.conf.*.accept_redirects = 1\n"
syst "a glob for a key that is not audited is not a finding" "" "net.ipv4.conf.*.arp_ignore = 1\nkernel.kptr_restrict = 2\n"
syst "a glob in a comment is not read" "" "# net.ipv4.conf.*.rp_filter = 0\nkernel.kptr_restrict = 2\n"
syst "* does not cross a dot: net.* names no audited net key" "" "net.* = 0\nkernel.kptr_restrict = 2\n"
syst "* does not cross a dot: a short glob names nothing" "" "net.ipv4.*.rp_filter = 0\nkernel.kptr_restrict = 2\n"
syst "kernel.* = 0 names the three audited kernel keys that sit directly under kernel" "$F1" "kernel.* = 0\n"
syskeys "... exactly those three" "kernel.dmesg_restrict kernel.kptr_restrict kernel.unprivileged_bpf_disabled"
syst "a glob with a leading dash is still a glob" "$F1" "-net.ipv4.conf.*.rp_filter = 0\n"
syst "a glob then a later explicit all = 1: default is still weak, at the glob's line" "$F1" "net.ipv4.conf.*.rp_filter = 0\n$RP_ALL = 1\n"
syskeys "... only default" "$RP_DEF"
syst "a glob then explicit all and default: nothing" "" "net.ipv4.conf.*.rp_filter = 0\n$RP_ALL = 1\n$RP_DEF = 2\n"
# RAN (review round 3, see the P-601 header): systemd-sysctl 257 and 249 and procps sysctl 4.0.4 and 4.0.2 never let a glob
# override an explicit assignment of the same key, in either order and across files, so an explicit weak value stays in force
# after a later hardening glob. The earlier brief ("the later of the two wins") was wrong for every loader that was run.
syst "an explicit weak value then a later hardening glob: the explicit weak value stays in force (RAN)" "$F1" "$RP_ALL = 0\nnet.ipv4.conf.*.rp_filter = 1\n"
syskeys "... only all" "$RP_ALL"
# The same pair the other way round is weak for default under every loader (RAN), and for all only under a loader that
# applies lines in file order, which none that was run does; both are reported, the second with that caveat.
syst "an explicit hardened value then a later weak glob: default is weak, and all under a file-order reading" "$F2" "$RP_ALL = 1\nnet.ipv4.conf.*.rp_filter = 0\n"
syskeys "... for both keys" "$RP_ALL $RP_DEF"
t="$(rg_tree)"; printf 'net.ipv4.conf.*.rp_filter = 0\n' | rg_put "$t" etc/sysctl.d/10-a.conf; printf '%s = 2\n' "$RP_ALL" | rg_put "$t" etc/sysctl.d/90-b.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 a glob in an earlier file, an explicit key in a later one: default is weak at the glob's line" "$(rg_locs "$o" WARN "Kernel hardening" "$t")" "etc/sysctl.d/10-a.conf:1 "
assert "P-601 ... and only default is named" "$(rg_msg "$o" WARN "Kernel hardening" | sed 's/.*(\(.*\)).*/\1/')" "$RP_DEF"; rm -rf "$t"
syst "-key excludes a key from the glob: only all is weak" "$F1" "net.ipv4.conf.*.rp_filter = 0\n-$RP_DEF\n"
syskeys "... only all" "$RP_ALL"
syst "-key before the glob excludes it as well" "$F2" "-$RP_DEF\nnet.ipv4.conf.*.rp_filter = 0\n"
syskeys "... only all" "$RP_ALL"
syst "excluding both keys leaves nothing" "" "net.ipv4.conf.*.rp_filter = 0\n-$RP_ALL\n-$RP_DEF\n"
syst "an exclusion does not stop an explicit assignment of the same key" "$F2" "-$RP_ALL\n$RP_ALL = 0\n"
t="$(rg_tree)"; printf 'kernel.kptr_restrict = 2\n-net.ipv4.conf.default.rp_filter\n' | rg_put "$t" etc/sysctl.d/10-a.conf
assert "P-601 an exclusion line is not a parse problem and the file passes" "$(rg_has "$(rg_full "$(rg 601)" "$t")" WARN "Parser coverage")$(rg_has "$(rg_full "$(rg 601)" "$t")" PASS "P-601")" "noyes"; rm -rf "$t"

# Review round 3. A glob in a bare exclusion excludes nothing. RAN 2026-12-11 in a privileged Debian container
# (systemd-sysctl 257.13, procps sysctl 4.0.4, `sysctl --system`), a weak glob net.ipv4.conf.*.rp_filter = 0, sentinel 2 =
# "never written":
#   -net.ipv4.conf.?*.rp_filter   in a later file, an earlier file, the same file before or after the glob
#                                 systemd all=0 default=0, procps all=0 default=0   (the weak glob is applied)
#   -net.ipv4.conf.[a]*.rp_filter in the same file                      systemd 0/0, procps 0/0
#   -net.ipv4.conf.*.rp_filter    in the same file, after the glob      systemd 2/2 (an exclusion with the glob's own text
#                                 replaces the glob entry, so nothing is written), procps 0/0 (one loader applies it)
#   -net.ipv4.conf.all.rp_filter  in a later file (a plain key)          systemd all=2 default=0, procps all=2 default=0
# The earlier code expanded a glob exclusion against the audited keys and deleted the glob's values, which read a weak
# host as clean (a SKIP). A glob exclusion is now ignored: it neither excludes nor deletes, and a weak glob stays reported.
syst2() { # <description> <expected WARN locs> <relative path 1> <content 1> <relative path 2> <content 2>; output in SYST_OUT
  local t; t="$(rg_tree)"; printf '%b' "$4" | rg_put "$t" "$3"; printf '%b' "$6" | rg_put "$t" "$5"
  SYST_OUT="$(rg_full "$(rg 601)" "$t")"
  assert "P-601 $1" "$(rg_locs "$SYST_OUT" WARN "Kernel hardening" "$t")" "$2"; rm -rf "$t"
}
GW="net.ipv4.conf.*.rp_filter = 0\n"; XD="etc/sysctl.d"
syst2 "a glob exclusion in a later file does not cancel a weak glob" "$XD/10-a.conf:1 " "$XD/10-a.conf" "$GW" "$XD/20-b.conf" "-net.ipv4.conf.?*.rp_filter\n"
syskeys "... both keys stay weak" "$RP_ALL $RP_DEF"
syst2 "a glob exclusion in an earlier file does not cancel a weak glob" "$XD/10-a.conf:1 " "$XD/05-b.conf" "-net.ipv4.conf.?*.rp_filter\n" "$XD/10-a.conf" "$GW"
syskeys "... both keys stay weak" "$RP_ALL $RP_DEF"
syst "a glob exclusion after the glob in the same file does not cancel it" "$F1" "${GW}-net.ipv4.conf.?*.rp_filter\n"
syskeys "... both keys stay weak" "$RP_ALL $RP_DEF"
syst "a glob exclusion before the glob in the same file does not cancel it" "$F2" "-net.ipv4.conf.?*.rp_filter\n$GW"
syskeys "... both keys stay weak" "$RP_ALL $RP_DEF"
syst "an exclusion with the glob's own text is still reported (procps applies it, systemd-sysctl does not)" "$F1" "${GW}-net.ipv4.conf.*.rp_filter\n"
syskeys "... both keys" "$RP_ALL $RP_DEF"
syst "a bracket glob exclusion does not cancel a weak glob" "$F1" "${GW}-net.ipv4.conf.[a]*.rp_filter\n"
syskeys "... both keys" "$RP_ALL $RP_DEF"
syst "a glob exclusion does not touch an explicit weak value either" "$F1" "$RP_ALL = 0\n-net.ipv4.conf.?*.rp_filter\n"
syst "a plain exclusion next to a glob exclusion still applies: only default stays weak" "$F1" "${GW}-net.ipv4.conf.?*.rp_filter\n-$RP_ALL\n"
syskeys "... only default" "$RP_DEF"
t="$(rg_tree)"; printf 'kernel.kptr_restrict = 2\n-net.ipv4.conf.?*.rp_filter\n' | rg_put "$t" etc/sysctl.d/10-a.conf; o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 a glob exclusion alone changes nothing: no finding, no parse problem" "$(rg_nrec "$o")$(rg_has "$o" WARN "Parser coverage")" "0no"; rm -rf "$t"

# Explicit key against glob, every cell. RAN 2026-12-11 (same containers): an explicit assignment of a key is never
# overridden by a glob, whichever comes first, in one file or two, under systemd-sysctl and procps alike. With
# E = "net.ipv4.conf.all.rp_filter = <e>" and G = "net.ipv4.conf.*.rp_filter = <g>":
#   e=0 g=1 (all four layouts)   all=0 default=1   -> all is weak, at the explicit line
#   e=1 g=0 (all four layouts)   all=1 default=0   -> default is weak, at the glob's line
# so a weak value is applied in every cell and P-601 must report it in every cell, naming the key that is weak.
xcell() { # <layout> <e> <g>: layout 1 same file E first, 2 same file G first, 3 two files E file first, 4 two files G file first
  local lay="$1" e="$2" g="$3" t el gl; t="$(rg_tree)"
  E="$RP_ALL = $e"; G="net.ipv4.conf.*.rp_filter = $g"
  case "$lay" in
    1) printf '%s\n%s\n' "$E" "$G" | rg_put "$t" $XD/10-a.conf; el="$XD/10-a.conf:1"; gl="$XD/10-a.conf:2" ;;
    2) printf '%s\n%s\n' "$G" "$E" | rg_put "$t" $XD/10-a.conf; gl="$XD/10-a.conf:1"; el="$XD/10-a.conf:2" ;;
    3) printf '%s\n' "$E" | rg_put "$t" $XD/10-e.conf; printf '%s\n' "$G" | rg_put "$t" $XD/20-g.conf; el="$XD/10-e.conf:1"; gl="$XD/20-g.conf:1" ;;
    4) printf '%s\n' "$G" | rg_put "$t" $XD/10-g.conf; printf '%s\n' "$E" | rg_put "$t" $XD/20-e.conf; gl="$XD/10-g.conf:1"; el="$XD/20-e.conf:1" ;;
  esac
  local o want wantkey; o="$(rg_full "$(rg 601)" "$t")"
  if [[ "$e" == 0 ]]; then want="$el"; wantkey="$RP_ALL"; else want="$gl"; wantkey="$RP_DEF"; fi
  assert "P-601 explicit all=$e vs glob=$g, layout $lay: weak reported at the line that applies it" "$(rg_locs "$o" WARN "Kernel hardening" "$t" | tr ' ' '\n' | grep -c "^$want\$")" "1"
  assert "P-601 explicit all=$e vs glob=$g, layout $lay: the explicit-wins reading names $wantkey" "$(rg_msg "$o" WARN "Kernel hardening" | sed 's/.*(\(.*\)).*/\1/' | tr ' ' '\n' | grep -c "^$wantkey\$")" "1"
  rm -rf "$t"
}
for lay in 1 2 3 4; do xcell "$lay" 0 1; xcell "$lay" 1 0; done

# Spellings, every one RAN 2026-12-11 against net.ipv4.conf.all.rp_filter (systemd-sysctl 257.13 and procps sysctl 4.0.4,
# privileged Debian container, Linux 7.0.14-linuxkit), sentinel 2 = "not written". Both loaders agree on every row:
#   applied as 0:  net/ipv4/conf/all/rp_filter = 0, -net.ipv4.conf.all.rp_filter = 0, -net/ipv4/conf/all/rp_filter = 0,
#                  key=0, key =0, key= 0, key<TAB>=<TAB>0, a CRLF line ending, net/ipv4/conf/*/rp_filter = 0 (a glob)
#   not applied:   a whole line starting with # or ; (also after leading blanks)
#   applied as 0:  "= 0 # why", "= 0 ; why" and "= 00" (also by a direct write to /proc, as are "0x0", " 0" and "0 junk";
#                  "+0" is refused): the kernel reads the leading number, so these are NOT refused
#   same key, two spellings: the later line wins whichever spelling it uses
# P-601 judges the first group and ignores the comment lines. The three "applied anyway" forms are not plain decimal
# numbers, so the check does not judge them: each is a parse problem (PASS withheld, never a finding on its own).
sysf() { # <description> <weak|parse|none> <content, printf %b>
  local t o; t="$(rg_tree)"; printf '%b' "$3" | rg_put "$t" etc/sysctl.d/10-a.conf; o="$(rg_full "$(rg 601)" "$t")"
  case "$2" in
    weak)  assert "P-601 spelling: $1 is judged weak at line 1" "$(rg_locs "$o" WARN "Kernel hardening" "$t")" "$F1" ;;
    parse) assert "P-601 spelling: $1 is a parse problem at line 1, never a pass" "$(rg_locs "$o" WARN "Parser coverage" "$t")$(rg_has "$o" PASS "P-601")" "${F1}no" ;;
    none)  assert "P-601 spelling: $1 is no finding and no parse problem" "$(rg_nrec "$o")" "0" ;;
  esac; rm -rf "$t"
}
sysf "a slash key" weak "net/ipv4/conf/all/rp_filter = 0\n"
sysf "a leading dash on an assignment" weak "-net.ipv4.conf.all.rp_filter = 0\n"
sysf "a leading dash and a slash key" weak "-net/ipv4/conf/all/rp_filter = 0\n"
sysf "no spaces around the equals sign" weak "net.ipv4.conf.all.rp_filter=0\n"
sysf "a space before the equals sign only" weak "net.ipv4.conf.all.rp_filter =0\n"
sysf "a space after the equals sign only" weak "net.ipv4.conf.all.rp_filter= 0\n"
sysf "tabs around the equals sign" weak "net.ipv4.conf.all.rp_filter\t=\t0\n"
sysf "a CRLF line ending" weak "net.ipv4.conf.all.rp_filter = 0\r\n"
sysf "a slash glob" weak "net/ipv4/conf/*/rp_filter = 0\n"
sysf "a hash comment line" none "# net.ipv4.conf.all.rp_filter = 0\n"
sysf "a semicolon comment line" none "; net.ipv4.conf.all.rp_filter = 0\n"
sysf "an indented hash comment" none "   # net.ipv4.conf.all.rp_filter = 0\n"
sysf "a trailing hash comment after the value (applied by both loaders)" parse "net.ipv4.conf.all.rp_filter = 0 # why\n"
sysf "a trailing semicolon comment after the value (applied by both loaders)" parse "net.ipv4.conf.all.rp_filter = 0 ; why\n"
sysf "leading zeros (applied by both loaders)" parse "net.ipv4.conf.all.rp_filter = 00\n"
syst "the same key in two spellings: the later (slash) strong value wins, nothing is weak" "" "$RP_ALL = 0\nnet/ipv4/conf/all/rp_filter = 1\n"
syst "the same key in two spellings: the later (dotted) strong value wins, nothing is weak" "" "net/ipv4/conf/all/rp_filter = 0\n$RP_ALL = 1\n"

# Stated limit, RAN 2026-12-11 (same containers): systemd-sysctl and procps merge sysctl.d files from /etc, /run and
# /usr/lib by file NAME (a later-sorting name wins, in any directory) and /etc/NAME masks /usr/lib/NAME. P-601 judges the
# files of one directory as a set and does not merge across directories, so a weak value that a later-sorting or masking
# file in another directory hardens is still reported (conservative: never a weak value missed, sometimes one the host
# overrides reported). Pinned here so the limit is a stated one and cannot drift silently.
t="$(rg_tree)"; printf '%s = 0\n' "$RP_ALL" | rg_put "$t" etc/sysctl.d/10-b.conf; printf '%s = 1\n' "$RP_ALL" | rg_put "$t" usr/lib/sysctl.d/50-a.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 limit: a weak value in etc that a later-sorting usr/lib file hardens is still reported (RAN: the host ends hardened)" "$(rg_locs "$o" WARN "Kernel hardening" "$t")" "etc/sysctl.d/10-b.conf:1 "; rm -rf "$t"
t="$(rg_tree)"; printf '%s = 1\n' "$RP_ALL" | rg_put "$t" etc/sysctl.d/10-b.conf; printf '%s = 0\n' "$RP_ALL" | rg_put "$t" usr/lib/sysctl.d/50-a.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 limit: a weak value in usr/lib that nothing hardens is reported (RAN: the host ends weak)" "$(rg_locs "$o" WARN "Kernel hardening" "$t")" "usr/lib/sysctl.d/50-a.conf:1 "; rm -rf "$t"

# Values: an audited key must hold a plain decimal number; anything else is a parse problem and does not replace
# the value in force, and never a pass. (RAN: the kernel applies "00", "0x0" and "0 # why" as 0, so these are unjudged,
# not refused; see the spellings table above.)
sysp() { # <description> <content, printf %b>
  local t o; t="$(rg_tree)"; printf '%b' "$2" | rg_put "$t" etc/sysctl.d/10-a.conf; o="$(rg_full "$(rg 601)" "$t")"
  assert "P-601 $1 is a parse problem, never a pass" "$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-601")$(rg_has "$o" WARN "Kernel hardening")" "yesnono"
  assert "P-601 $1: the parse problem names the line" "$(rg_locs "$o" WARN "Parser coverage" "$t")" "etc/sysctl.d/10-a.conf:1 "; rm -rf "$t"
}
sysp "a word for a value" "kernel.kptr_restrict = off\n"
sysp "a value with a trailing comment" "kernel.kptr_restrict = 0 # temporary\n"
sysp "a value with leading zeros" "kernel.kptr_restrict = 00\n"
sysp "a hexadecimal value" "kernel.kptr_restrict = 0x0\n"
sysp "a quoted value" "kernel.kptr_restrict = \"0\"\n"
sysp "an empty value" "kernel.kptr_restrict =\n"
sysp "a negative value" "kernel.kptr_restrict = -1\n"
sysp "a decimal value" "kernel.kptr_restrict = 1.0\n"
sysp "a plus sign" "kernel.kptr_restrict = +0\n"
sysp "two values for a single-value key" "net.ipv4.ip_forward = 1 1\n"
sysp "a glob key with a word for a value" "net.ipv4.conf.*.rp_filter = strict\n"
sysp "a glob key with a trailing comment" "net.ipv4.conf.*.rp_filter = 0 # all of them\n"
sysp "a bracket glob that the check does not model" "net.ipv4.conf.[a]ll.rp_filter = 0\n"
t="$(rg_tree)"; printf 'kernel.kptr_restrict = 0\nkernel.kptr_restrict = off\n' | rg_put "$t" etc/sysctl.d/10-a.conf; o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 a refused line does not replace the value in force: the earlier weak line is reported, with the parse problem" "$(rg_locs "$o" WARN "Kernel hardening" "$t")$(rg_has "$o" WARN "Parser coverage")" "etc/sysctl.d/10-a.conf:1 yes"; rm -rf "$t"
t="$(rg_tree)"; printf 'kernel.kptr_restrict = 2\nkernel.printk = 4 4 1 7\nvm.overcommit_ratio = lots\n' | rg_put "$t" etc/sysctl.d/10-a.conf; o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 a multi-value or unaudited key with a non-number is not a parse problem" "$(rg_has "$o" WARN "Parser coverage")$(rg_has "$o" PASS "P-601")" "noyes"; rm -rf "$t"

# A selected sysctl file that sets no audited key is never a PASS.
for c in 'vm.swappiness = 10\n' 'kernel.printk = 4 4 1 7\nfs.file-max = 1000000\n' 'net.core.somaxconn = 1024\n'; do
  t="$(rg_tree)"; printf '%b' "$c" | rg_put "$t" etc/sysctl.d/10-a.conf; o="$(rg_full "$(rg 601)" "$t")"
  assert "P-601 a sysctl file with no audited key is not a PASS (a SKIP): $(printf '%b' "$c" | head -1)" "$(rg_has "$o" PASS "P-601")$(rg_has "$o" SKIP "P-601")$(rg_nrec "$o")" "noyes0"; rm -rf "$t"
done

# Hostile globs finish inside the limit (an iterative matcher; the check is killed at 20 s).
RG_RUN_SCRIPT=""
IFS= read -r -d '' RG_RUN_SCRIPT <<'RGEOS' || true
unset -f grep 2>/dev/null || true
record() { printf 'REC:%s|%s|%s\n' "$1" "$2" "$3"; [[ -n "${4:-}" ]] && printf '%s\n' "$4" | sed 's/^/FND:/'; return 0; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
RGEOS
rg_limited() { # <check_file> <dir>: like rg_full, but a check still running after 20 seconds is killed and prints RG-TIMEOUT
  local o rc
  o="$(_HARNESS_FIXTURE="$2" _HARNESS_CHECK="$1" perl -e 'alarm 20; exec @ARGV' bash --noprofile --norc -c "$RG_RUN_SCRIPT" 2>/dev/null)"; rc=$?
  if [[ "$rc" -eq 142 || "$rc" -eq 124 || "$rc" -eq 14 ]]; then printf 'RG-TIMEOUT\n'; else printf '%s\n' "$o"; fi
}
hostile() { # <description> <expected finding locs> <awk BEGIN body building the hostile key into h>
  local t o; t="$(rg_tree)"; mkdir -p "$t/etc/sysctl.d"
  awk "function rep(u, n,   s) { s = u; while (length(s) < n * length(u)) s = s s; return substr(s, 1, n * length(u)) } BEGIN { $3; printf \"%s = 0\\n\", h; printf \"net.ipv4.conf.*.rp_filter = 0\\n\" }" > "$t/etc/sysctl.d/10-a.conf"
  o="$(rg_limited "$(rg 601)" "$t")"
  assert "P-601 hostile glob ($1) finishes inside the limit" "$(printf '%s\n' "$o" | grep -c RG-TIMEOUT | tr -d ' ')" "0"
  assert "P-601 hostile glob ($1): it names nothing and the next line is still judged" "$(rg_locs "$o" WARN "Kernel hardening" "$t")" "$2"
  rm -rf "$t"
}
hostile "sixty thousand star-a pairs in one component" "etc/sysctl.d/10-a.conf:2 " 'h = "net.ipv4.conf." rep("*a", 60000) ".rp_filter"'
hostile "a hundred thousand stars in one component" "etc/sysctl.d/10-a.conf:2 " 'h = "net.ipv4.conf." rep("*", 100000) "x.rp_filter"'
hostile "a hundred thousand question marks" "etc/sysctl.d/10-a.conf:2 " 'h = "net.ipv4.conf." rep("?", 100000) ".rp_filter"'
hostile "thirty thousand star components" "etc/sysctl.d/10-a.conf:2 " 'h = "net" rep(".*", 30000) ".rp_filter"'
hostile "alternating stars and question marks" "etc/sysctl.d/10-a.conf:2 " 'h = "net.ipv4.conf." rep("*?", 40000) "z.rp_filter"'

# The file listing is a pipeline of three programs; each exit status counts (find, the path filter, sort).
real_find="$(command -v find)"; shimf="$(rg_tree)"
printf '#!/bin/sh\nexit 1\n' > "$shimf/find"; chmod +x "$shimf/find"
for fx in rings-sysctl-bad rings-sysctl-clean rings-sysctl-empty; do
  o="$( ( PATH="$shimf:$PATH"; export PATH; rg_full "$(rg 601)" "$RG_FX/$fx" ) )"
  assert "P-601 a find that fails with no output on $fx ends in the Parser coverage WARN" "$(rg_has "$o" WARN "Parser coverage")" "yes"
  assert "P-601 a find that fails with no output on $fx records no PASS and no SKIP" "$(printf '%s\n' "$o" | grep -cE '^REC:(PASS|SKIP)\|' | tr -d ' ')" "0"
done
printf '#!/bin/sh\n%s "$@"\nexit 1\n' "$real_find" > "$shimf/find"
for fx in rings-sysctl-bad rings-sysctl-clean; do
  o="$( ( PATH="$shimf:$PATH"; export PATH; rg_full "$(rg 601)" "$RG_FX/$fx" ) )"
  assert "P-601 a find that lists the files and then fails on $fx ends in the Parser coverage WARN" "$(rg_has "$o" WARN "Parser coverage")" "yes"
  assert "P-601 a find that lists the files and then fails on $fx records no PASS and no SKIP" "$(printf '%s\n' "$o" | grep -cE '^REC:(PASS|SKIP)\|' | tr -d ' ')" "0"
done
o="$( ( PATH="$shimf:$PATH"; export PATH; rg_full "$(rg 601)" "$RG_FX/rings-sysctl-bad" ) )"
assert "P-601 a failing find after a full listing still reports what it found" "$(rg_has "$o" WARN "Kernel hardening")" "yes"
printf '#!/bin/sh\ncat >/dev/null\nexit 2\n' > "$shimf/sort"; chmod +x "$shimf/sort"; rm -f "$shimf/find"
for fx in rings-sysctl-clean rings-sysctl-empty; do
  o="$( ( PATH="$shimf:$PATH"; export PATH; rg_full "$(rg 601)" "$RG_FX/$fx" ) )"
  assert "P-601 a sort that fails on $fx ends in the Parser coverage WARN" "$(rg_has "$o" WARN "Parser coverage")" "yes"
  assert "P-601 a sort that fails on $fx records no PASS and no SKIP" "$(printf '%s\n' "$o" | grep -cE '^REC:(PASS|SKIP)\|' | tr -d ' ')" "0"
done
rm -rf "$shimf"

# ===========================================================================
# P-601 review round 3: an explicit key against a glob (RAN, see the P-601 header)
# ===========================================================================
# Every call site of "resolve a key to one value from several candidates" in P-601 (the category, not the one reported):
#   1 explicit against glob (the finding)            2 explicit against explicit      3 glob against glob
#   4 bare -key against a glob                       5 bare -key against an explicit assignment
#   6 file order: sysctl.d in byte order, then etc/sysctl.conf      7 the ip_forward host-class declaration per candidate
# Each is pinned below. Two readings are reported: explicit-wins (every loader that was run) and file order (none was).
SYST_NOTE="overrides an explicit assignment"
sysnote() { assert "P-601 $1" "$([[ "$(rg_msg "$SYST_OUT" WARN "Kernel hardening")" == *"$SYST_NOTE"* ]] && echo yes || echo no)" "$2"; }

# 1: explicit against glob, both orders, one file and two files.
syst "explicit weak all, a later glob names only all and hardens it: still weak (explicit wins)" "$F1" "$RP_ALL = 0\nnet.ipv4.conf.a*.rp_filter = 1\n"
sysnote "... and that is not a file-order finding, so no caveat" "no"
syst "a glob that names only all hardens it, then an explicit weak all: weak at the explicit line" "$F2" "net.ipv4.conf.a*.rp_filter = 1\n$RP_ALL = 0\n"
sysnote "... no caveat" "no"
syst "explicit hardened all, a later weak glob that names only all: a file-order finding only" "$F2" "$RP_ALL = 1\nnet.ipv4.conf.a*.rp_filter = 0\n"
sysnote "... carries the caveat that loaders do not apply it" "yes"
syst "a weak glob that names only all, then an explicit hardened all: nothing" "" "net.ipv4.conf.a*.rp_filter = 0\n$RP_ALL = 1\n"
syst "explicit weak all and a later weak glob: both lines are reported" "$F1$F2" "$RP_ALL = 0\nnet.ipv4.conf.*.rp_filter = 0\n"
syskeys "... all at its explicit line and default at the glob" "$RP_ALL $RP_DEF"
sysnote "... neither is a file-order finding" "no"
t="$(rg_tree)"; printf '%s = 0\n' "$RP_ALL" | rg_put "$t" etc/sysctl.d/10-a.conf; printf 'net.ipv4.conf.*.rp_filter = 1\n' | rg_put "$t" etc/sysctl.d/90-b.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 an explicit weak all in an earlier file, a hardening glob in a later file: weak at the explicit line" "$(rg_locs "$o" WARN "Kernel hardening" "$t")" "etc/sysctl.d/10-a.conf:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'net.ipv4.conf.*.rp_filter = 1\n' | rg_put "$t" etc/sysctl.d/10-a.conf; printf '%s = 0\n' "$RP_ALL" | rg_put "$t" etc/sysctl.d/90-b.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 a hardening glob in an earlier file, an explicit weak all in a later file: weak at the explicit line" "$(rg_locs "$o" WARN "Kernel hardening" "$t")" "etc/sysctl.d/90-b.conf:1 "; rm -rf "$t"
t="$(rg_tree)"; printf '%s = 0\n' "$RP_ALL" | rg_put "$t" etc/sysctl.d/10-a.conf; printf 'net.ipv4.conf.*.rp_filter = 1\n' | rg_put "$t" etc/sysctl.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 an explicit weak all in sysctl.d, a hardening glob in etc/sysctl.conf (applied after): weak at the explicit line" "$(rg_locs "$o" WARN "Kernel hardening" "$t")" "etc/sysctl.d/10-a.conf:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'net.ipv4.conf.*.rp_filter = 0\n' | rg_put "$t" etc/sysctl.d/10-a.conf; printf '%s = 1\n%s = 2\n' "$RP_ALL" "$RP_DEF" | rg_put "$t" etc/sysctl.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 a weak glob in sysctl.d, hardened explicit keys in etc/sysctl.conf: nothing, in either reading" "$(rg_nrec "$o")" "0"; rm -rf "$t"
syst "the slash form of an explicit key against a dotted glob" "$F1" "net/ipv4/conf/all/rp_filter = 0\nnet.ipv4.conf.*.rp_filter = 1\n"
syst "a question-mark glob never overrides an explicit weak key" "$F1" "$RP_ALL = 0\nnet.ipv4.conf.?ll.rp_filter = 2\n"
syst "explicit hardened kernel keys, then kernel.* = 0: bpf is weak under every loader, the other two under a file-order reading" "$F3" "kernel.kptr_restrict = 2\nkernel.dmesg_restrict = 1\nkernel.* = 0\n"
syskeys "... the three kernel keys, two of them only under file order" "kernel.dmesg_restrict kernel.kptr_restrict kernel.unprivileged_bpf_disabled"
sysnote "... with the caveat" "yes"

# 2: explicit against explicit, 3: glob against glob (RAN: the later one wins, in both loaders).
syst "the same key twice: weak then hardened is nothing" "" "$RP_ALL = 0\n$RP_ALL = 1\n"
syst "the same key twice: hardened then weak is weak at the later line" "$F2" "$RP_ALL = 1\n$RP_ALL = 0\n"
syst "the same glob twice: weak then hardened is nothing" "" "net.ipv4.conf.*.rp_filter = 0\nnet.ipv4.conf.*.rp_filter = 1\n"
syst "the same glob twice: hardened then weak is weak at the later line" "$F2" "net.ipv4.conf.*.rp_filter = 1\nnet.ipv4.conf.*.rp_filter = 0\n"
syst "two different globs naming the same key: the later one wins" "$F2" "net.ipv4.conf.*.rp_filter = 1\nnet.ipv4.conf.a*.rp_filter = 0\n"
syskeys "... only all" "$RP_ALL"

# 4, 5: bare -key. RAN: it keeps a key out of every glob wherever it sits. After an explicit assignment systemd-sysctl
# cancels that assignment (the key is never written) and procps leaves it applied, so the explicit weak value is kept
# in the report: it is applied by one of the two loaders.
syst "an explicit weak all, then -all: still reported (procps applies it, systemd-sysctl does not)" "$F1" "$RP_ALL = 0\n-$RP_ALL\n"
syst "-all, then an explicit weak all: reported at the explicit line" "$F2" "-$RP_ALL\n$RP_ALL = 0\n"
syst "-all keeps a weak glob off all even when the glob comes first" "$F1" "net.ipv4.conf.*.rp_filter = 0\n-$RP_ALL\n"
syskeys "... only default" "$RP_DEF"

# A file that holds only bare -key lines is a sysctl file too: RAN, a -key line in a file of its own keeps the key out of
# a glob in another file (systemd-sysctl 257, procps sysctl 4.0.4).
t="$(rg_tree)"; printf 'net.ipv4.conf.a*.rp_filter = 0\n' | rg_put "$t" etc/sysctl.d/10-a.conf; printf -- '-%s\n' "$RP_ALL" | rg_put "$t" etc/sysctl.d/20-b.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 a -key line alone in a later file keeps the key out of an earlier glob: nothing" "$(rg_nrec "$o")" "0"; rm -rf "$t"
t="$(rg_tree)"; printf -- '-%s\n' "$RP_ALL" | rg_put "$t" etc/sysctl.d/10-a.conf; printf 'net.ipv4.conf.a*.rp_filter = 0\n' | rg_put "$t" etc/sysctl.d/20-b.conf
o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 a -key line alone in an earlier file keeps the key out of a later glob: nothing" "$(rg_nrec "$o")" "0"; rm -rf "$t"
t="$(rg_tree)"; printf -- '-kernel.printk\n' | rg_put "$t" etc/sysctl.d/10-a.conf; o="$(rg_full "$(rg 601)" "$t")"
assert "P-601 a sysctl file of bare -key lines only is a SKIP (read, nothing audited), never a PASS" "$(rg_has "$o" SKIP "P-601")$(rg_has "$o" PASS "P-601")$(rg_nrec "$o")" "yesno0"; rm -rf "$t"

# 7: the ip_forward declaration is read per candidate. An annotated explicit assignment is declared; a later unannotated
# glob that sets the same value is a different line with no declaration of its own.
syst "an annotated explicit ip_forward, then an unannotated weak glob that names it: a file-order finding at the glob" "$F3" "# preston-check: router\nnet.ipv4.ip_forward = 1\nnet.ipv4.ip_* = 1\n"
sysnote "... with the caveat" "yes"
syst "an unannotated weak glob that names ip_forward, then an annotated explicit one: declared, nothing" "" "net.ipv4.ip_* = 1\n# preston-check: router\nnet.ipv4.ip_forward = 1\n"

# The header says what was run and what was not.
f="$(rg 601)"; hdr="$(sed -n '1,/^PRESTON_META$/p' "$f"; sed -n '/^# Values and globs/,/^AWK_SYSCTL/p' "$f")"
for needle in "systemd-sysctl 257" "systemd-sysctl 249" "procps sysctl 4.0.4" "procps sysctl 4.0.2" "3.3.17" "busybox" "NOT RUN"; do
  assert "P-601 the header records the loader: $needle" "$([[ "$hdr" == *"$needle"* ]] && echo yes || echo no)" "yes"
done

# ===========================================================================
# P-600 review round 3: the keyword is read the way sshd's strdelim reads it (RAN, OpenSSH_10.0p2, sshd -T -f)
# ===========================================================================
# sshd splits the keyword off with strdelim, where a double quote is a delimiter: "KW" yes, "KW"<TAB>yes, "KW"yes and
# "KW" "yes" are all KW = yes; a quote inside the word cuts it there (Per"mit"RootLogin is the keyword Permit, which
# sshd refuses, and Permit"RootLogin" is PermitRootLogin); a closing quote is not followed by the separator skipping an
# unquoted keyword gets ("KW"=yes and "KW" = yes hand sshd the value =yes and =, which it refuses); an empty first token
# (leading blanks, a leading =, or "") is skipped once, so ""KW yes and =KW yes are honoured and "" "" KW yes is ignored;
# a quote with no partner at the start of a line makes sshd ignore the line silently; a keyword starting with # after
# unquoting is a comment; single quotes are not delimiters ('KW' yes is refused); a form feed at the end of a line is
# stripped. A line sshd refuses is a parse problem, never a pass.
kwl() { # <description> <fail|weak|parse|none> <line, printf %b>
  local t o; t="$(rg_tree)"; printf '%b\n' "$3" | rg_put "$t" etc/ssh/sshd_config; o="$(ssh_run "$t")"
  case "$2" in
    fail)  assert "P-600 keyword: $1 is honoured, FAIL at line 1" "$(rg_locs "$o" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config:1 " ;;
    weak)  assert "P-600 keyword: $1 is honoured, WARN at line 1" "$(rg_locs "$o" WARN "SSH daemon baseline" "$t")" "etc/ssh/sshd_config:1 " ;;
    parse) assert "P-600 keyword: $1 is a parse problem at line 1, never a pass and never a finding" "$(rg_locs "$o" WARN "Parser coverage" "$t")$(rg_has "$o" PASS "P-600")$(rg_has "$o" FAIL "SSH authentication open")$(rg_has "$o" WARN "SSH daemon baseline")" "etc/ssh/sshd_config:1 nonono" ;;
    none)  assert "P-600 keyword: $1 is ignored as sshd ignores it: no finding and no parse problem" "$(rg_nrec "$o")" "0" ;;
  esac
  rm -rf "$t"
}
kwl 'a double-quoted keyword' fail '"PermitRootLogin" yes'
kwl 'a quoted keyword and a tab' fail '"PermitRootLogin"\tyes'
kwl 'a quoted keyword and two blanks' fail '"PermitRootLogin"   yes'
kwl 'a quoted keyword with no separator' fail '"PermitRootLogin"yes'
kwl 'a quoted keyword and a quoted value' fail '"PermitRootLogin" "yes"'
kwl 'a quoted keyword with leading blanks' fail '   "PermitRootLogin" yes'
kwl 'a quoted keyword with a leading tab' fail '\t"PermitRootLogin" yes'
kwl 'a quoted keyword and a trailing comment' fail '"PermitRootLogin" yes # why'
kwl 'a quoted keyword in upper case' fail '"PERMITROOTLOGIN" yes'
kwl 'a quote that joins two halves of the keyword' fail 'Permit"RootLogin" yes'
kwl 'an empty quoted token before the keyword' fail '"" PermitRootLogin yes'
kwl 'an empty quoted token glued to the keyword' fail '""PermitRootLogin yes'
kwl 'an empty quoted token before a quoted keyword' fail '"" "PermitRootLogin" yes'
kwl 'a leading equals sign' fail '=PermitRootLogin yes'
kwl 'a leading equals sign and blanks' fail '  =  PermitRootLogin yes'
kwl 'a leading equals sign before a quoted keyword' fail '= "PermitRootLogin" yes'
kwl 'a form feed at the end of the line' fail 'PermitRootLogin yes\f'
kwl 'a quoted PasswordAuthentication' fail '"PasswordAuthentication" yes'
kwl 'a quoted PermitEmptyPasswords' fail '"PermitEmptyPasswords" yes'
kwl 'a quoted ChallengeResponseAuthentication (the alias)' weak '"ChallengeResponseAuthentication" yes'
# Refused by sshd (RAN): a parse problem, never a pass.
kwl 'a quoted keyword followed by =value' parse '"PermitRootLogin"=yes'
kwl 'a quoted keyword followed by " = value"' parse '"PermitRootLogin" = yes'
kwl 'a quote in the middle of the word' parse 'Per"mit"RootLogin yes'
kwl 'a keyword cut short by its closing quote' parse '"PermitRoot"Login yes'
kwl 'a quote pair that swallows the separator' parse 'PermitRootLogin" "yes'
kwl 'a doubled closing quote' parse '"PermitRootLogin"" yes'
kwl 'a quoted keyword with a blank inside' parse '"Permit RootLogin" yes'
kwl 'a single-quoted keyword' parse "'PermitRootLogin' yes"
kwl 'a quoted keyword with no argument' parse '"PermitRootLogin"'
kwl 'a quoted keyword with two arguments' parse '"PermitRootLogin" yes no'
# Silently ignored by sshd (RAN): the check reports the quote with no partner anyway, because the author meant a setting.
kwl 'a quote with no partner at the start of the line (sshd ignores the whole line)' parse '"PermitRootLogin yes'
kwl 'a quoted keyword that starts with a hash (a comment to sshd)' none '"#PermitRootLogin" yes'
kwl 'two empty quoted tokens before the keyword (sshd ignores the line)' none '"" "" PermitRootLogin yes'
kwl 'a quoted keyword the check does not audit' none '"Banner" /etc/issue'
kwl 'a comment holding a quote with no partner' none '# "PermitRootLogin yes'
kwl 'a quoted DenyUsers (not audited, not compared)' none '"DenyUsers" *'

# One call site per keyword compared: the audited table, include, match, allowusers, allowgroups, the Match criterion.
for kv in 'PasswordAuthentication yes|FAIL|SSH authentication open' 'PermitEmptyPasswords yes|FAIL|SSH authentication open' \
          'PermitRootLogin yes|FAIL|SSH authentication open' 'KbdInteractiveAuthentication yes|WARN|SSH daemon baseline' \
          'X11Forwarding yes|WARN|SSH daemon baseline' 'AllowAgentForwarding yes|WARN|SSH daemon baseline' \
          'AllowTcpForwarding yes|WARN|SSH daemon baseline' 'MaxAuthTries 10|WARN|SSH daemon baseline' \
          'LoginGraceTime 120|WARN|SSH daemon baseline' 'LogLevel QUIET|WARN|SSH daemon baseline' \
          'Ciphers aes128-cbc|WARN|SSH daemon baseline' 'MACs hmac-md5|WARN|SSH daemon baseline'; do
  IFS='|' read -r kvline kvst kvlab <<< "$kv"; kvkw="${kvline%% *}"; kvval="${kvline#* }"
  t="$(rg_tree)"; printf '"%s" %s\n' "$kvkw" "$kvval" | rg_put "$t" etc/ssh/sshd_config
  assert "P-600 site audited($kvkw): the quoted keyword is judged" "$(rg_locs "$(ssh_run "$t")" "$kvst" "$kvlab" "$t")" "etc/ssh/sshd_config:1 "; rm -rf "$t"
done
t="$(rg_tree)"; printf '"Include" /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config
printf 'PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config.d/10-a.conf
assert "P-600 site include: a quoted Include reads the drop-ins first" "$(rg_locs "$(ssh_run "$t")" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config.d/10-a.conf:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'Inc"lude" /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config
printf 'PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config.d/10-a.conf
assert "P-600 site include: Include with a quote inside the word is still an Include" "$(rg_locs "$(ssh_run "$t")" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config.d/10-a.conf:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication yes\n"Match" all\n  PasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config
assert "P-600 site match: a quoted Match all makes the earlier weak global line dead" "$(rg_nrec "$(ssh_run "$t")")" "0"; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication no\n"Match" User bob\n  PasswordAuthentication yes\n' | rg_put "$t" etc/ssh/sshd_config
assert "P-600 site match: a quoted Match User block that weakens a value is reported at its Match line" "$(rg_locs "$(ssh_run "$t")" WARN "Match block" "$t")" "etc/ssh/sshd_config:2 "; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication yes\n"Match" "ALL"\n  PasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config
assert "P-600 site match criterion: quoted upper-case ALL after a quoted Match is still all" "$(rg_nrec "$(ssh_run "$t")")" "0"; rm -rf "$t"
t="$(rg_tree)"; printf 'AllowUsers alice\n"AllowUsers" *\n' | rg_put "$t" etc/ssh/sshd_config
assert "P-600 site allowusers: a quoted AllowUsers with a wildcard is reported at its own line" "$(rg_locs "$(ssh_run "$t")" WARN "SSH allow-list" "$t")" "etc/ssh/sshd_config:2 "; rm -rf "$t"
t="$(rg_tree)"; printf '"AllowGroups" *\n' | rg_put "$t" etc/ssh/sshd_config
assert "P-600 site allowgroups: a quoted AllowGroups with a wildcard is reported" "$(rg_locs "$(ssh_run "$t")" WARN "SSH allow-list" "$t")" "etc/ssh/sshd_config:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'Match User bob\n  "AllowUsers" *\n' | rg_put "$t" etc/ssh/sshd_config
assert "P-600 site allowusers in a block: a quoted AllowUsers inside a Match block is reported at the Match line" "$(rg_locs "$(ssh_run "$t")" WARN "SSH allow-list" "$t")" "etc/ssh/sshd_config:1 "; rm -rf "$t"
t="$(rg_tree)"; printf 'PasswordAuthentication no\n"PasswordAuthentication" yes\n' | rg_put "$t" etc/ssh/sshd_config
assert "P-600 first value wins applies to a quoted keyword too: a later quoted weak line is dead" "$(rg_nrec "$(ssh_run "$t")")" "0"; rm -rf "$t"
t="$(rg_tree)"; printf '"PasswordAuthentication" yes\nPasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config
assert "P-600 first value wins applies to a quoted keyword too: an earlier quoted weak line is the one in force" "$(rg_locs "$(ssh_run "$t")" FAIL "SSH authentication open" "$t")" "etc/ssh/sshd_config:1 "; rm -rf "$t"
# A template line the check does not know is skipped silently as before; only a quote-split or quote-holding keyword is a parse problem.
t="$(rg_tree)"; printf '{%% if hardened %%}\n{{ extra }} yes\nPasswordAuthentication no\n' | rg_put "$t" etc/ssh/sshd_config.j2
assert "P-600 template lines (braces) are not a parse problem" "$(rg_has "$(ssh_run "$t")" WARN "Parser coverage")" "no"; rm -rf "$t"
# A very long line is bounded (linear scan, a parse problem past 64 KiB for an audited keyword).
t="$(rg_tree)"; mkdir -p "$t/etc/ssh"; awk 'BEGIN { s = "\""; for (i = 0; i < 20; i++) s = s s; printf "%s PermitRootLogin yes\n", substr(s, 1, 200000) }' > "$t/etc/ssh/sshd_config"
o="$(rg_limited "$(rg 600)" "$t")"
assert "P-600 a 200 KB line of quotes finishes inside the limit" "$(printf '%s\n' "$o" | grep -c RG-TIMEOUT | tr -d ' ')" "0"; rm -rf "$t"
