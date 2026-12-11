# shellcheck shell=bash
###############################################################################
# tests/lib/test_rings_network_edge.sh — Behavioural tests for the network and
# edge half of the Security Rings family: P-604 firewall default policy, P-605
# edge bypass and forwarded-header trust, P-606 metadata service and egress.
#
# The Security Rings Cookbook (written 2026-12-10) is the oracle for the tables
# below: its quoted input chain is the clean P-604 fixture and each mutant
# weakens one line, requiring exactly the matching finding.
#
# Re-checked against the real tools while writing these (manually, in a Debian
# container; CI does not run Docker):
#   RAN  nftables 1.1.3 with CAP_NET_ADMIN: a chain loaded with no policy is
#        listed as `policy accept`; `flags dormant` and the replace idiom (table X,
#        delete table X, table X {...}) load, twice; a `delete table` after a
#        definition leaves an empty ruleset; `nft -c -f` accepted all seven nft
#        fixture files under testdata/rings-firewall-*.
#   RAN  the published CloudFormation resource specification (version 275.0.0):
#        MetadataOptions exists on AWS::EC2::Instance and on
#        AWS::AutoScaling::LaunchConfiguration, and under LaunchTemplateData on a
#        launch template, so all three can be judged.
# Not run here: sshd, nginx, Traefik, Caddy, Gunicorn and Uvicorn behaviour, and
# how a container runtime's published ports interact with an input-only ruleset.
#
# Fixture trees under testdata/ (not tests/, which the checks exclude):
#   rings-firewall-*, rings-edge-*, rings-metadata-*   bad / clean / empty
# Each bad tree carries a RINGSMARK marker on a flagged line; each clean tree
# carries the look-alikes and a tests/ directory using every pattern on purpose.
###############################################################################

echo "--- Security rings: network and edge check tests ---"

source "$ROOT/lib/check_metadata.sh"

RG_CHECKS="$ROOT/checks"
RG_IDS="604 605 606"

rg() { ls "$RG_CHECKS"/"$1"-*.sh | head -1; }
rg_tree_of() { echo "$ROOT/testdata/rings-$1-$2"; }
case_name() { case "$1" in 604) echo firewall ;; 605) echo edge ;; 606) echo metadata ;; esac; }

# rg_records <check_file> <fixture_dir>: REC|status|label lines, then FINDING:<finding> lines.
rg_records() {
  _HARNESS_FIXTURE="$2" _HARNESS_CHECK="$1" bash --noprofile --norc <<'RGREC' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf 'REC|%s|%s|%s\n' "$1" "$2" "$3"; [[ -n "${4:-}" ]] && printf '%s\n' "$4" | sed 's/^/FINDING:/'; return 0; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
RGREC
}

# rg_strict <check_file> <fixture_dir>: as the real runner executes a check, under pipefail.
rg_strict() {
  _HARNESS_FIXTURE="$2" _HARNESS_CHECK="$1" bash --noprofile --norc <<'RGSTRICT' 2>/dev/null
unset -f grep 2>/dev/null || true
set -uo pipefail
record() { printf 'RESULT:%s:%s\n' "$1" "$2"; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
RGSTRICT
}

# rg_has <output> <status> <label fragment>: yes or no, over run_check_output lines.
rg_has() { printf '%s\n' "$1" | grep -F "RESULT:$2:" | grep -qF "$3" && echo yes || echo no; }
# rg_labels <output> <status>: the sorted labels carrying that status, one line.
rg_labels() { printf '%s\n' "$1" | grep -F "RESULT:$2:" | cut -d: -f3- | LC_ALL=C sort | tr '\n' ',' ; }

# assert_rg_absent <description> <check_file> <fixture_dir> <status> <label>
assert_rg_absent() {
  local desc="$1" check_file="$2" fixture="$3" status="$4" label="$5" out hit
  out=$(run_check_output "$check_file" "$fixture")
  hit=$(printf '%s\n' "$out" | grep -F "RESULT:$status:" | grep -F "$label" || true)
  if [[ -z "$hit" ]]; then
    PASS=$((PASS+1)); echo "  PASS: $desc"
  else
    FAIL=$((FAIL+1)); FAIL_NAMES+=("$desc"); echo "  FAIL: $desc"
    printf '%s\n' "$hit" | sed 's/^/      /'
  fi
}

# assert_rg_quiet <description> <check_file> <fixture_dir>: no WARN and no FAIL.
assert_rg_quiet() {
  local desc="$1" check_file="$2" fixture="$3" out bad
  out=$(run_check_output "$check_file" "$fixture")
  bad=$(printf '%s\n' "$out" | grep -E '^RESULT:(WARN|FAIL):' || true)
  if [[ -z "$bad" ]]; then
    PASS=$((PASS+1)); echo "  PASS: $desc"
  else
    FAIL=$((FAIL+1)); FAIL_NAMES+=("$desc"); echo "  FAIL: $desc"
    printf '%s\n' "$bad" | sed 's/^/      /'
  fi
}

rg_put() { mkdir -p "$(dirname "$1/$2")"; cat > "$1/$2"; }   # rg_put <dir> <relative path> < content

# ---------------------------------------------------------------------------
# Structure: the shared helper blocks are byte-identical in every check, the
# metadata contract holds, and no construct bash 3.2 or BSD tools lack is used.
# ---------------------------------------------------------------------------
RG_SCAN_REF=$(sed -n '/# --- pqc-common:begin/,/# --- pqc-common:end/p' "$RG_CHECKS/361-pq-key-exchange-readiness.sh" | sed '1d;$d' | cksum)
RG_PARSE_REF=$(sed -n '/# --- fin-parse:begin/,/# --- fin-parse:end/p' "$RG_CHECKS/580-cross-account-cloud-trust.sh" | cksum)
assert_true "the reference scan helper body from P-361 is non-empty" \
  "$([[ -n "$(sed -n '/# --- pqc-common:begin/,/# --- pqc-common:end/p' "$RG_CHECKS/361-pq-key-exchange-readiness.sh" | sed '1d;$d')" ]] && echo true || echo false)"
assert_true "the reference parser-coverage block from P-580 is non-empty" \
  "$([[ -n "$(sed -n '/# --- fin-parse:begin/,/# --- fin-parse:end/p' "$RG_CHECKS/580-cross-account-cloud-trust.sh")" ]] && echo true || echo false)"

for n in $RG_IDS; do
  f="$(rg $n)"
  assert "P-$n shared helper body is identical to P-361's" \
    "$(sed -n '/# --- scan-common:begin/,/# --- scan-common:end/p' "$f" | sed '1d;$d' | cksum)" "$RG_SCAN_REF"
  assert "P-$n parser-coverage block is identical to P-580's" \
    "$(sed -n '/# --- fin-parse:begin/,/# --- fin-parse:end/p' "$f" | cksum)" "$RG_PARSE_REF"
  assert "P-$n carries the scan-common and fin-parse markers exactly once each" \
    "$(grep -cE '^# --- (scan-common|fin-parse):(begin|end)' "$f")" "4"
  assert "P-$n runs every awk parser through _fin_awk (one xargs awk call, in the helper)" \
    "$(grep -c 'xargs -0 awk' "$f" | tr -d ' ')" "1"
  assert "P-$n has no pipe into grep -q (an early-exiting reader under pipefail)" \
    "$(grep -cE '\|[[:space:]]*(grep|egrep)[[:space:]]+-[a-zA-Z]*q' "$f" | tr -d ' ')" "0"
  assert "P-$n ends by reporting parser coverage" "$(tail -n 1 "$f")" "_fin_parse_report \"P-$n\""
  assert "P-$n passes no file list through the environment (ENVIRON names are small constants)" \
    "$(grep -oh 'ENVIRON\["[A-Za-z_]*"\]' "$f" | sort -u | tr '\n' ' ')" \
    "$(grep -oh 'ENVIRON\["[A-Za-z_]*"\]' "$f" | sort -u | grep -E 'ENVIRON\["(PFX|SKIP)"\]' | tr '\n' ' ')"
  bare=$(sed '/# --- scan-common:begin/,/# --- scan-common:end/d;/# --- fin-parse:begin/,/# --- fin-parse:end/d' "$f" \
    | grep -cE "(^|[|;({][[:space:]]*|=\"[^\"]*\"[[:space:]]+|C[[:space:]]+)awk[[:space:]]+[-'\"]" | tr -d ' ')
  assert "P-$n runs no awk outside _fin_awk and the shared helpers" "$bare" "0"
  # Program text is data: a single-quoted literal, never built from anything scanned.
  assert "P-$n awk programs are single-quoted literals (AWK_* variables, none interpolated)" \
    "$(grep -E '^AWK_[A-Z_]+=' "$f" | grep -vcE "^AWK_[A-Z_]+='$" | tr -d ' ')" "0"
  assert "P-$n never interpolates a variable into a sed or awk program" \
    "$(grep -E 'sed( -[A-Za-z]+)* "[^"]*\$[{(A-Za-z_]|awk( -[A-Za-z]+)* "[^"]*\$[{(A-Za-z_]' "$f" | grep -vcE '_fin_awk|_fin_filter|ENVIRON|xargs -0 awk|PFX=' | tr -d ' ')" "0"
  bad=$(grep -nE 'grep[^|]* -[A-Za-z]*P|declare -A|mapfile|readarray|\$\{[A-Za-z_]+\^\^|\$\{[A-Za-z_]+,,|sed -i|(^|[^A-Za-z0-9_-])eval[[:space:]]' "$f" | grep -v '^[0-9]*:[[:space:]]*#' || true)
  assert "P-$n uses no grep -P, associative arrays, mapfile, case expansion, sed -i or eval" "$bad" ""
  assert "P-$n has no \\b word boundary in a pattern" "$(grep -c '\\b' "$f" | tr -d ' ')" "0"
  assert "P-$n uses no gawk-only function" \
    "$(grep -cE '(^|[^A-Za-z0-9_])(gensub|strftime|systime|asort|asorti|patsplit|tolower_|toupper_)[[:space:]]*\(' "$f" | tr -d ' ')" "0"
done

for n in $RG_IDS; do
  f="$(rg $n)"
  parse_check_metadata "$f"
  assert "P-$n id matches its filename"         "$META_ID" "P-$n"
  assert "P-$n is tagged security-rings"        "$([[ ",$META_TAGS," == *,security-rings,* ]] && echo yes || echo no)" "yes"
  assert "P-$n is a free static-grep check"     "$META_MIN_TIER/$META_RUNTIME_CLASS" "free/static-grep"
  assert "P-$n applies to any language"         "$META_LANGUAGES" "any"
  assert "P-$n is version 1.0.0 added in 1.9.0" "$META_VERSION/$META_ADDED_IN" "1.0.0/1.9.0"
  assert "P-$n is an infrastructure check"      "$META_CATEGORY" "infra-scan"
  assert "P-$n declares framework controls"     "$([[ -n "$META_FRAMEWORKS" && "$META_FRAMEWORKS" == *:* ]] && echo yes || echo no)" "yes"
  assert "P-$n declares a CWE"                  "$([[ -n "$META_CWE" ]] && echo yes || echo no)" "yes"
  assert "P-$n origin says reported"            "$(printf '%s' "$META_ORIGIN" | grep -qiE 'reported' && echo yes || echo no)" "yes"
  assert "P-$n origin cites the Security Rings Cookbook" "$(printf '%s' "$META_ORIGIN" | grep -qF 'Security Rings Cookbook' && echo yes || echo no)" "yes"
  assert "P-$n has a false-positive rate" \
    "$([[ "$META_FALSE_POSITIVE_RATE" == high || "$META_FALSE_POSITIVE_RATE" == medium || "$META_FALSE_POSITIVE_RATE" == low ]] && echo yes || echo no)" "yes"
done
for pair in "604:ring2-network" "605:ring1-edge" "606:ring2-network"; do
  parse_check_metadata "$(rg "${pair%%:*}")"
  assert "P-${pair%%:*} carries its ring tag ${pair##*:}" "$([[ ",$META_TAGS," == *,${pair##*:},* ]] && echo yes || echo no)" "yes"
done
parse_check_metadata "$(rg 605)"
assert "P-605 declares a high false-positive rate (the origin site is a heuristic)" "$META_FALSE_POSITIVE_RATE" "high"
parse_check_metadata "$(rg 606)"
assert "P-606 declares a high false-positive rate (an allow-all egress is the usual default)" "$META_FALSE_POSITIVE_RATE" "high"

# ---------------------------------------------------------------------------
# Bad trees: every site finds something, at the expected status and place.
# ---------------------------------------------------------------------------
RG_FW_BAD="$(rg_tree_of firewall bad)";   RG_FW_CLEAN="$(rg_tree_of firewall clean)";   RG_FW_EMPTY="$(rg_tree_of firewall empty)"
RG_ED_BAD="$(rg_tree_of edge bad)";       RG_ED_CLEAN="$(rg_tree_of edge clean)";       RG_ED_EMPTY="$(rg_tree_of edge empty)"
RG_MD_BAD="$(rg_tree_of metadata bad)";   RG_MD_CLEAN="$(rg_tree_of metadata clean)";   RG_MD_EMPTY="$(rg_tree_of metadata empty)"

assert_warns "P-604 bad: base chains with policy accept and no policy"       "$(rg 604)" "$RG_FW_BAD" "Base chain default policy"
assert_warns "P-604 bad: an input chain only in an ip table"                 "$(rg 604)" "$RG_FW_BAD" "Address-family coverage"
assert_warns "P-604 bad: an unconditional accept in a drop-policy chain"     "$(rg 604)" "$RG_FW_BAD" "Unconditional accept"
assert_warns "P-604 bad: a delete after the table is defined"                "$(rg 604)" "$RG_FW_BAD" "Ruleset not judgeable"
assert_warns "P-604 bad: iptables, ufw, iptables-save and firewalld defaults" "$(rg 604)" "$RG_FW_BAD" "Legacy firewall defaults"

assert_warns "P-605 bad: forwarded headers trusted from every peer"          "$(rg 605)" "$RG_ED_BAD" "Forwarded client address trusted from any peer"
assert_warns "P-605 bad: an origin open to the world behind an unbound edge" "$(rg 605)" "$RG_ED_BAD" "Origin reachable without the edge"

assert_warns "P-606 bad: no metadata_options, optional tokens, wide hops"    "$(rg 606)" "$RG_MD_BAD" "Instance metadata service"
assert_warns "P-606 bad: allow-all egress in HCL and CloudFormation"         "$(rg 606)" "$RG_MD_BAD" "Unrestricted egress"

# The exact locations, so a check that flags the wrong line fails (line numbers are those of the fixtures).
rg_locs() { rg_records "$(rg "$1")" "$2" | sed -n 's/^FINDING://p' | sed "s#^$2/##" | LC_ALL=C sort | tr '\n' ' '; }
assert "P-604 reports exactly these locations on the bad tree" \
  "$(rg_locs 604 "$RG_FW_BAD")" \
  "etc/default/ufw:2 etc/iptables/rules.v4:7 firewall/delete-after.nft:3 firewall/delete-after.nft:7 firewall/ip-only.nft:3 firewall/open-policy.nft:3 firewall/open-policy.nft:7 firewall/unconditional.nft:3 firewall/unconditional.nft:6 firewalld/zones/open.xml:2 scripts/firewall.sh:3 scripts/firewall.sh:4 scripts/firewall.sh:5 scripts/firewall.sh:6 "
assert "P-605 reports exactly these locations on the bad tree" \
  "$(rg_locs 605 "$RG_ED_BAD")" \
  "Caddyfile:3 Dockerfile:2 Dockerfile:3 deploy/gunicorn.conf.py:2 deploy/nginx.conf:3 deploy/traefik.yml:5 infra/edge.tf:13 infra/edge.tf:21 infra/edge.tf:35 infra/template.yaml:11 infra/template.yaml:23 src/server.js:4 src/server.js:5 src/server.js:6 "
assert "P-606 reports exactly these locations on the bad tree" \
  "$(rg_locs 606 "$RG_MD_BAD")" \
  "infra/instances.tf:13 infra/instances.tf:2 infra/instances.tf:23 infra/instances.tf:31 infra/network.tf:15 infra/network.tf:26 infra/network.tf:9 infra/template.yaml:12 infra/template.yaml:26 infra/template.yaml:3 "

# ---------------------------------------------------------------------------
# Clean trees: the handled counterpart and the look-alikes pass, and a tests/
# directory that uses every flagged pattern on purpose is excluded.
# ---------------------------------------------------------------------------
assert_passes "P-604 clean: the cookbook's default-drop ruleset and the look-alikes" "$(rg 604)" "$RG_FW_CLEAN" "nftables base chains"
assert_passes "P-604 clean: DROP defaults, the trusted zone and mangle ACCEPT"       "$(rg 604)" "$RG_FW_CLEAN" "Legacy firewall defaults"
assert_passes "P-605 clean: hop counts, private ranges, commented-out forms"         "$(rg 605)" "$RG_ED_CLEAN" "Forwarded client address trusted from any peer"
assert_passes "P-605 clean: an edge whose origin is bound by a prefix list and header" "$(rg 605)" "$RG_ED_CLEAN" "Origin reachable without the edge"
assert_passes "P-606 clean: required tokens, a disabled endpoint, variables, dynamic" "$(rg 606)" "$RG_MD_CLEAN" "Instance metadata service"
assert_passes "P-606 clean: narrowed egress, ingress rules and variable protocols"   "$(rg 606)" "$RG_MD_CLEAN" "Unrestricted egress"
for n in $RG_IDS; do
  assert_rg_quiet "P-$n clean tree raises no WARN or FAIL" "$(rg $n)" "$(rg_tree_of "$(case_name $n)" clean)"
done

# ---------------------------------------------------------------------------
# Empty trees: prose only means nothing to report.
# ---------------------------------------------------------------------------
assert_skips "P-604 empty tree skips" "$(rg 604)" "$RG_FW_EMPTY" "Firewall default policy"
assert_skips "P-605 empty tree skips the forwarded-header site" "$(rg 605)" "$RG_ED_EMPTY" "Forwarded client address"
assert_skips "P-605 empty tree skips the origin site"           "$(rg 605)" "$RG_ED_EMPTY" "Origin reachable"
assert_skips "P-606 empty tree skips the metadata site"         "$(rg 606)" "$RG_MD_EMPTY" "Instance metadata service"
assert_skips "P-606 empty tree skips the egress site"           "$(rg 606)" "$RG_MD_EMPTY" "Unrestricted egress"
for n in $RG_IDS; do
  assert_rg_quiet "P-$n empty tree raises no WARN or FAIL" "$(rg $n)" "$(rg_tree_of "$(case_name $n)" empty)"
done

# ---------------------------------------------------------------------------
# The cookbook as oracle, P-604. The input chain is quoted from chapter 4 recipe 2; each mutant changes one thing
# and must produce exactly its finding. The weakened ruleset for each was also accepted by `nft -c` in a container.
# ---------------------------------------------------------------------------
rg_nft_wrap() { printf 'table %s ring2 {\n%s\n}\n' "$1" "$2"; }
RG_COOKBOOK_INPUT='  chain input {
      type filter hook input priority filter; policy drop;

       iif "lo" accept
       ct state invalid drop
       ct state established,related accept
  }'
RG_COOKBOOK_FWD='  chain forward {
      type filter hook forward priority filter; policy drop;
  }'

rg_nft_case() {   # <description> <expected WARN labels, comma-terminated> <file name> <content>
  local d out; d="$(mktemp -d)"
  printf '%s\n' "$4" | rg_put "$d" "firewall/$3"
  out="$(run_check_output "$(rg 604)" "$d")"
  assert "P-604 $1" "$(rg_labels "$out" WARN)" "$2"
  rm -rf "$d"
}
rg_nft_case "the cookbook's input and forward chains pass clean" "" ring2.nft "$(rg_nft_wrap inet "$RG_COOKBOOK_INPUT
$RG_COOKBOOK_FWD")"
rg_nft_case "mutant: input policy accept is exactly the policy finding" "P-604 Base chain default policy," ring2.nft \
  "$(rg_nft_wrap inet "$(printf '%s' "$RG_COOKBOOK_INPUT" | sed 's/policy drop/policy accept/')
$RG_COOKBOOK_FWD")"
rg_nft_case "mutant: no policy word at all is the policy finding (an unset policy is accept)" "P-604 Base chain default policy," ring2.nft \
  "$(rg_nft_wrap inet "$(printf '%s' "$RG_COOKBOOK_INPUT" | sed 's/ policy drop;//')
$RG_COOKBOOK_FWD")"
rg_nft_case "mutant: a forward chain with no policy is the policy finding" "P-604 Base chain default policy," ring2.nft \
  "$(rg_nft_wrap inet "$RG_COOKBOOK_INPUT
  chain forward {
      type filter hook forward priority filter;
  }")"
rg_nft_case "mutant: the same chains in an ip table leave IPv6 open" "P-604 Address-family coverage," ring2.nft \
  "$(rg_nft_wrap ip "$RG_COOKBOOK_INPUT
$RG_COOKBOOK_FWD")"
rg_nft_case "an ip table plus an ip6 table covers both families" "" ring2.nft \
  "$(rg_nft_wrap ip "$RG_COOKBOOK_INPUT")
$(rg_nft_wrap ip6 "$RG_COOKBOOK_INPUT")"
rg_nft_case "mutant: a bare counter accept is an unconditional accept" "P-604 Unconditional accept," ring2.nft \
  "$(rg_nft_wrap inet "$(printf '%s' "$RG_COOKBOOK_INPUT" | sed 's/ct state invalid drop/ct state invalid drop\n       counter accept/')
$RG_COOKBOOK_FWD")"
rg_nft_case "mutant: a logged accept is an unconditional accept" "P-604 Unconditional accept," ring2.nft \
  "$(rg_nft_wrap inet "$(printf '%s' "$RG_COOKBOOK_INPUT" | sed 's/ct state invalid drop/ct state invalid drop\n       log prefix "in: " level info accept/')
$RG_COOKBOOK_FWD")"
rg_nft_case "a conditional accept with a set whose braces sit inside the rule passes" "" ring2.nft \
  "$(rg_nft_wrap inet "$(printf '%s' "$RG_COOKBOOK_INPUT" | sed 's/ct state invalid drop/ip saddr { 192.0.2.0\/24, 198.51.100.0\/24 } tcp dport 22 accept/')
$RG_COOKBOOK_FWD")"
rg_nft_case "a multi-line set definition does not end the chain early" "P-604 Base chain default policy," ring2.nft \
  'table inet ring2 {
  set admins {
    type ipv4_addr
    elements = { 192.0.2.1,
                 192.0.2.2 }
  }
  chain input {
    type filter hook input priority filter;
    ip saddr @admins accept
  }
}'
rg_nft_case "a chain whose opening brace is on the next line is still read" "P-604 Base chain default policy," ring2.nft \
  'table inet ring2
{
  chain input
  {
    type filter hook input priority filter; policy accept;
  }
}'
rg_nft_case "the one-line command form with policy drop passes" "" cmd.nft \
  'add table inet filter
add chain inet filter input { type filter hook input priority 0; policy drop; }
add chain inet filter forward { type filter hook forward priority 0; policy drop; }'
rg_nft_case "the one-line command form with no policy is the policy finding" "P-604 Base chain default policy," cmd.nft \
  'add table inet filter
add chain inet filter input { type filter hook input priority 0; }'
rg_nft_case "a dormant table hooks nothing and is not counted" "" ring2.nft \
  'table inet parked {
  flags dormant;
  chain input { type filter hook input priority filter; policy accept; }
}
table inet live {
  chain input { type filter hook input priority filter; policy drop; }
}'
rg_nft_case "a flush ruleset before the tables is fine" "" ring2.nft \
  "flush ruleset
$(rg_nft_wrap inet "$RG_COOKBOOK_INPUT")"
rg_nft_case "the replace idiom (declare, delete, define) is fine" "" ring2.nft \
  "table inet ring2
delete table inet ring2
$(rg_nft_wrap inet "$RG_COOKBOOK_INPUT")"
rg_nft_case "a delete after the table is defined makes the ruleset not judgeable" "P-604 Ruleset not judgeable," ring2.nft \
  "$(rg_nft_wrap inet "$RG_COOKBOOK_INPUT")
delete table inet ring2"
rg_nft_case "a flush table after the definition makes it not judgeable too" "P-604 Ruleset not judgeable," ring2.nft \
  "$(rg_nft_wrap inet "$RG_COOKBOOK_INPUT")
flush table inet ring2"
rg_nft_case "a commented-out policy accept is not read" "" ring2.nft \
  "$(rg_nft_wrap inet "$(printf '%s' "$RG_COOKBOOK_INPUT" | sed 's/iif "lo" accept/iif "lo" accept # policy accept/')")"
rg_nft_case "a brace and a hash inside a quoted log prefix are not syntax" "" ring2.nft \
  "$(rg_nft_wrap inet "$(printf '%s' "$RG_COOKBOOK_INPUT" | sed 's/ct state invalid drop/log prefix "drop #{1}: " level info/')")"
rg_nft_case "an output chain with policy accept is not judged" "" ring2.nft \
  "$(rg_nft_wrap inet "$RG_COOKBOOK_INPUT
$RG_COOKBOOK_FWD
  chain output { type filter hook output priority filter; policy accept; }")"
rg_nft_case "a NAT prerouting chain with policy accept is not input or forward" "" ring2.nft \
  'table ip nat {
  chain prerouting { type nat hook prerouting priority dstnat; policy accept; }
}'

# Unbalanced braces: the file does not say what it appears to say, so the result is Parser coverage, never a pass.
rg_ub="$(mktemp -d)"
printf 'table inet ring2 {\n  chain input {\n    type filter hook input priority filter; policy drop;\n}\n' | rg_put "$rg_ub" firewall/unbalanced.nft
rg_ub_out="$(run_check_output "$(rg 604)" "$rg_ub")"
assert "P-604 reports an unbalanced ruleset as Parser coverage" "$(rg_has "$rg_ub_out" WARN "Parser coverage")" "yes"
assert "P-604 records no nftables PASS for an unbalanced ruleset" "$(rg_has "$rg_ub_out" PASS "nftables base chains")" "no"
assert "P-604 names the unbalanced file" \
  "$(rg_records "$(rg 604)" "$rg_ub" | grep -c 'FINDING:.*unbalanced.nft:1')" "1"
rm -rf "$rg_ub"

# iptables-save keeps defaults on :CHAIN POLICY lines; only the filter table's INPUT and FORWARD count.
rg_ipt_case() {   # <description> <expect yes|no> <content>
  local d out; d="$(mktemp -d)"
  printf '%s\n' "$3" | rg_put "$d" etc/iptables/rules.v4
  out="$(run_check_output "$(rg 604)" "$d")"
  assert "P-604 $1" "$(rg_has "$out" WARN "Legacy firewall defaults")" "$2"
  rm -rf "$d"
}
rg_ipt_case "iptables-save: filter INPUT ACCEPT is flagged"          yes $'*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\nCOMMIT'
rg_ipt_case "iptables-save: filter FORWARD ACCEPT is flagged"        yes $'*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\nCOMMIT'
rg_ipt_case "iptables-save: filter OUTPUT ACCEPT is not judged"      no  $'*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT'
rg_ipt_case "iptables-save: mangle and nat INPUT ACCEPT are not filter" no $'*mangle\n:INPUT ACCEPT [0:0]\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\nCOMMIT'
rg_ipt_case "iptables-save: a table that ended before the filter table does not leak its state" yes $'*mangle\n:INPUT ACCEPT [0:0]\nCOMMIT\n*filter\n:INPUT ACCEPT [0:0]\nCOMMIT'

rg_cmd_case() {   # <description> <expect yes|no> <file> <content>
  local d out; d="$(mktemp -d)"
  printf '%s\n' "$4" | rg_put "$d" "$3"
  out="$(run_check_output "$(rg 604)" "$d")"
  assert "P-604 $1" "$(rg_has "$out" WARN "Legacy firewall defaults")" "$2"
  rm -rf "$d"
}
rg_cmd_case "iptables -P INPUT ACCEPT in a script is flagged"        yes scripts/fw.sh 'iptables -P INPUT ACCEPT'
rg_cmd_case "ip6tables -P FORWARD ACCEPT is flagged"                 yes scripts/fw.sh 'ip6tables -P FORWARD ACCEPT'
rg_cmd_case "iptables -P OUTPUT ACCEPT is not judged"                no  scripts/fw.sh 'iptables -P OUTPUT ACCEPT'
rg_cmd_case "iptables -P INPUT DROP is clean"                        no  scripts/fw.sh 'iptables -P INPUT DROP'
rg_cmd_case "a commented-out iptables default is not read"           no  scripts/fw.sh '# iptables -P INPUT ACCEPT'
rg_cmd_case "ufw default allow incoming is flagged"                  yes scripts/fw.sh 'ufw default allow incoming'
rg_cmd_case "ufw default deny incoming is clean"                     no  scripts/fw.sh 'ufw default deny incoming'
rg_cmd_case "DEFAULT_INPUT_POLICY ACCEPT is flagged"                 yes etc/default/ufw 'DEFAULT_INPUT_POLICY="ACCEPT"'
rg_cmd_case "DEFAULT_FORWARD_POLICY DROP is clean"                   no  etc/default/ufw 'DEFAULT_FORWARD_POLICY="DROP"'
rg_cmd_case "a firewalld zone with target ACCEPT is flagged"         yes firewalld/zones/open.xml '<zone target="ACCEPT"></zone>'
rg_cmd_case "the trusted zone accepts by definition"                 no  firewalld/zones/trusted.xml '<zone target="ACCEPT"></zone>'
rg_cmd_case "a zone with target %%REJECT%% is clean"                 no  firewalld/zones/public.xml '<zone target="%%REJECT%%"></zone>'

# Where nft is installed and allowed to run, it must agree that the clean ruleset is valid. Without nft, or without
# CAP_NET_ADMIN (which `nft -c` needs to read the kernel's state), this prints SKIPPED and asserts nothing.
if command -v nft >/dev/null 2>&1 && nft -c -f "$RG_FW_CLEAN/firewall/ring2.nft" >/dev/null 2>&1; then
  assert "nft -c accepts every nft fixture of the firewall trees" \
    "$(for f in "$RG_FW_BAD"/firewall/*.nft "$RG_FW_CLEAN"/firewall/*.nft; do nft -c -f "$f" >/dev/null 2>&1 || echo "$f"; done | tr '\n' ' ')" ""
else
  echo "  SKIPPED: nft is absent or may not run here; the fixtures were accepted by nft -c 1.1.3 in a container"
fi

# ---------------------------------------------------------------------------
# P-605 mutants and look-alikes.
# ---------------------------------------------------------------------------
rg_fwd_case() {   # <description> <expect yes|no> <file> <content>
  local d out; d="$(mktemp -d)"
  printf '%s\n' "$4" | rg_put "$d" "$3"
  out="$(run_check_output "$(rg 605)" "$d")"
  assert "P-605 $1" "$(rg_has "$out" WARN "Forwarded client address")" "$2"
  rm -rf "$d"
}
rg_fwd_case "Express trust proxy true is flagged"               yes src/a.js "app.set('trust proxy', true);"
rg_fwd_case "Express trust proxy with a double-quoted key"      yes src/a.js 'app.set("trust proxy", true)'
rg_fwd_case "Express trust proxy 0.0.0.0/0 is flagged"          yes src/a.js "app.set('trust proxy', '0.0.0.0/0');"
rg_fwd_case "Express trust proxy as a list of 0.0.0.0/0"        yes src/a.js "app.set('trust proxy', ['0.0.0.0/0']);"
rg_fwd_case "Express enable('trust proxy') is flagged"          yes src/a.js "app.enable('trust proxy');"
rg_fwd_case "Fastify trustProxy: true is flagged"               yes src/a.js 'const f = fastify({ trustProxy: true });'
rg_fwd_case "Koa app.proxy = true is flagged"                   yes src/a.js 'app.proxy = true;'
rg_fwd_case "a config object with 'trust proxy': true"          yes config/server.js "module.exports = { 'trust proxy': true };"
rg_fwd_case "trust proxy 1 (a hop count) is clean"              no  src/a.js "app.set('trust proxy', 1);"
rg_fwd_case "trust proxy loopback is clean"                     no  src/a.js "app.set('trust proxy', 'loopback');"
rg_fwd_case "trust proxy true in a // comment is not read"      no  src/a.js "// app.set('trust proxy', true);"
rg_fwd_case "the word true elsewhere on the line is not read"   no  src/a.js "app.set('trust proxy', 'trueclient');"
rg_fwd_case "Gunicorn forwarded_allow_ips = * is flagged"       yes deploy/gunicorn.conf.py 'forwarded_allow_ips = "*"'
rg_fwd_case "a Gunicorn command line with * is flagged"         yes Dockerfile 'CMD gunicorn --forwarded-allow-ips="*" app:app'
rg_fwd_case "Uvicorn --forwarded-allow-ips '*' is flagged"      yes Dockerfile "CMD uvicorn app:app --forwarded-allow-ips '*'"
rg_fwd_case "FORWARDED_ALLOW_IPS=* in an env file is flagged"   yes .env 'FORWARDED_ALLOW_IPS=*'
rg_fwd_case "FORWARDED_ALLOW_IPS in compose YAML is flagged"    yes deploy/compose.yml 'FORWARDED_ALLOW_IPS: "*"'
rg_fwd_case "a private forwarded-allow-ips is clean"            no  Dockerfile 'CMD uvicorn app:app --forwarded-allow-ips 10.0.0.5'
rg_fwd_case "Traefik forwardedHeaders.insecure=true on a command line" yes deploy/compose.yml '      - --entrypoints.web.forwardedheaders.insecure=true'
rg_fwd_case "Traefik YAML forwardedHeaders insecure true"       yes traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders:\n      insecure: true'
rg_fwd_case "Traefik YAML forwardedHeaders trustedIPs 0.0.0.0/0" yes traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders:\n      trustedIPs:\n        - 0.0.0.0/0'
rg_fwd_case "Traefik TOML forwardedHeaders insecure"            yes traefik.toml $'[entryPoints.web.forwardedHeaders]\n  insecure = true'
rg_fwd_case "Traefik insecure true under a different key is not read" no traefik.yml $'tls:\n  options:\n    insecure: true\nentryPoints:\n  web:\n    forwardedHeaders:\n      insecure: false'
rg_fwd_case "Caddy trusted_proxies 0.0.0.0/0 is flagged"        yes Caddyfile $'{\n  servers {\n    trusted_proxies static 0.0.0.0/0\n  }\n}'
rg_fwd_case "Caddy trusted_proxies private_ranges is clean"     no  Caddyfile $'{\n  servers {\n    trusted_proxies static private_ranges\n  }\n}'
rg_fwd_case "nginx set_real_ip_from 0.0.0.0/0 with a forwarded header" yes deploy/nginx.conf $'set_real_ip_from 0.0.0.0/0;\nreal_ip_header X-Forwarded-For;'
rg_fwd_case "nginx ::/0 with X-Real-IP is flagged"              yes deploy/nginx.conf $'set_real_ip_from ::/0;\nreal_ip_header X-Real-IP;'
rg_fwd_case "nginx set_real_ip_from 0.0.0.0/0 with proxy_protocol and no forwarded header is inert" no deploy/nginx.conf $'set_real_ip_from 0.0.0.0/0;\nreal_ip_header proxy_protocol;'
rg_fwd_case "nginx set_real_ip_from a private range is clean"   no  deploy/nginx.conf $'set_real_ip_from 10.0.0.0/8;\nreal_ip_header X-Forwarded-For;'
rg_fwd_case "nginx world range in a comment is not read"        no  deploy/nginx.conf $'# set_real_ip_from 0.0.0.0/0;\nreal_ip_header X-Forwarded-For;'

# The nginx header and the trusted range may live in different files, as conf.d snippets do.
rg_ng="$(mktemp -d)"
printf 'set_real_ip_from 0.0.0.0/0;\n' | rg_put "$rg_ng" conf.d/realip.conf
printf 'real_ip_header X-Forwarded-For;\n' | rg_put "$rg_ng" nginx.conf
assert "P-605 reads an nginx trusted range and its forwarded header across two files" \
  "$(rg_has "$(run_check_output "$(rg 605)" "$rg_ng")" WARN "Forwarded client address")" "yes"
rm -rf "$rg_ng"

rg_org_case() {   # <description> <expect yes|no|skip> <file> <content> [<file2> <content2>]
  local d out; d="$(mktemp -d)"
  printf '%s\n' "$4" | rg_put "$d" "$3"
  [[ -n "${5:-}" ]] && printf '%s\n' "$6" | rg_put "$d" "$5"
  out="$(run_check_output "$(rg 605)" "$d")"
  case "$2" in
    yes)  assert "P-605 $1" "$(rg_has "$out" WARN "Origin reachable without the edge")" "yes" ;;
    no)   assert "P-605 $1" "$(rg_has "$out" WARN "Origin reachable without the edge")$(rg_has "$out" PASS "Origin reachable without the edge")" "noyes" ;;
    skip) assert "P-605 $1" "$(rg_has "$out" SKIP "Origin reachable without the edge")" "yes" ;;
  esac
  rm -rf "$d"
}
RG_CF='resource "aws_cloudfront_distribution" "site" {
  enabled = true
}'
rg_sg_443() { printf 'resource "aws_security_group" "o" {\n  ingress {\n    from_port   = %s\n    to_port     = %s\n    protocol    = "%s"\n    cidr_blocks = ["%s"]\n  }\n}\n' "$1" "$2" "$3" "$4"; }
rg_org_case "an open 443 ingress behind an unbound CloudFront is flagged"  yes infra/a.tf "$RG_CF
$(rg_sg_443 443 443 tcp 0.0.0.0/0)"
rg_org_case "an open ingress range that contains 443 is flagged"          yes infra/a.tf "$RG_CF
$(rg_sg_443 0 65535 tcp 0.0.0.0/0)"
rg_org_case "an open 80 ingress is flagged"                               yes infra/a.tf "$RG_CF
$(rg_sg_443 80 80 tcp 0.0.0.0/0)"
rg_org_case "an every-protocol open ingress is flagged (it includes 443)" yes infra/a.tf "$RG_CF
$(rg_sg_443 0 0 -1 0.0.0.0/0)"
rg_org_case "an IPv6 ::/0 ingress on 443 is flagged"                      yes infra/a.tf "$RG_CF
$(rg_sg_443 443 443 tcp ::/0)"
rg_org_case "an open ingress on 22 only is not this check's"              no  infra/a.tf "$RG_CF
$(rg_sg_443 22 22 tcp 0.0.0.0/0)"
rg_org_case "an open range that excludes 80 and 443 is clean"             no  infra/a.tf "$RG_CF
$(rg_sg_443 8000 9000 tcp 0.0.0.0/0)"
rg_org_case "an open UDP 443 rule is not a web ingress"                   no  infra/a.tf "$RG_CF
$(rg_sg_443 443 443 udp 0.0.0.0/0)"
rg_org_case "a private-range 443 ingress is clean"                        no  infra/a.tf "$RG_CF
$(rg_sg_443 443 443 tcp 10.0.0.0/8)"
rg_org_case "a port that is a variable is not guessed at"                 no  infra/a.tf "$RG_CF
$(printf 'resource "aws_security_group" "o" {\n  ingress {\n    from_port   = var.p\n    to_port     = var.p\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')"
rg_org_case "an open 443 ingress with no edge in the repository is not this check's" skip infra/a.tf "$(rg_sg_443 443 443 tcp 0.0.0.0/0)"
rg_org_case "a Cloudflare record with proxied = false is not an edge"     skip infra/a.tf 'resource "cloudflare_record" "www" {
  proxied = false
}
resource "aws_security_group" "o" {
  ingress {
    from_port = 443
    to_port = 443
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}'
rg_org_case "a proxied Cloudflare record is an edge"                      yes infra/a.tf 'resource "cloudflare_record" "www" {
  proxied = true
}
resource "aws_security_group" "o" {
  ingress {
    from_port = 443
    to_port = 443
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}'
rg_org_case "a Cloudflare tunnel is an edge"                              yes infra/a.tf 'resource "cloudflare_zero_trust_tunnel_cloudflared" "t" {}
resource "aws_security_group" "o" {
  ingress {
    from_port = 443
    to_port = 443
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}'
rg_org_case "an AWS managed prefix list data source in another file is not a binding: the open rule is reported" yes infra/a.tf "$RG_CF
$(rg_sg_443 443 443 tcp 0.0.0.0/0)" infra/b.tf 'data "aws_ec2_managed_prefix_list" "cf" { name = "com.amazonaws.global.cloudfront.origin-facing" }'
rg_org_case "authenticated origin pulls elsewhere do not silence an open rule: it is reported as unproven" yes infra/a.tf "$RG_CF
$(rg_sg_443 443 443 tcp 0.0.0.0/0)" infra/b.tf 'resource "cloudflare_authenticated_origin_pulls" "a" {}'
rg_org_case "a listener-rule header check elsewhere does not silence an open rule: it is reported as unproven" yes infra/a.tf "$RG_CF
$(rg_sg_443 443 443 tcp 0.0.0.0/0)" infra/b.tf 'resource "aws_lb_listener_rule" "r" {
  condition {
    http_header { http_header_name = "x-origin" }
  }
}'
rg_org_case "authenticated origin pulls with no open rule bind the origin" no infra/a.tf "$RG_CF
$(rg_sg_443 443 443 tcp 10.0.0.0/8)" infra/b.tf 'resource "cloudflare_authenticated_origin_pulls" "a" {}'
rg_org_case "a listener-rule header check with no open rule binds the origin" no infra/a.tf "$RG_CF
$(rg_sg_443 443 443 tcp 10.0.0.0/8)" infra/b.tf 'resource "aws_lb_listener_rule" "r" {
  condition {
    http_header { http_header_name = "x-origin" }
  }
}'
rg_org_case "an ingress rule as its own resource is read"                  yes infra/a.tf "$RG_CF
resource \"aws_security_group_rule\" \"web\" {
  type        = \"ingress\"
  from_port   = 443
  to_port     = 443
  protocol    = \"tcp\"
  cidr_blocks = [\"0.0.0.0/0\"]
}"
rg_org_case "an egress rule with a world cidr on 443 is not an ingress"    no infra/a.tf "$RG_CF
resource \"aws_security_group_rule\" \"web\" {
  type        = \"egress\"
  from_port   = 443
  to_port     = 443
  protocol    = \"tcp\"
  cidr_blocks = [\"0.0.0.0/0\"]
}"
rg_org_case "a CloudFormation open 443 ingress behind CloudFront is flagged" yes infra/t.yaml 'Resources:
  Cdn:
    Type: AWS::CloudFront::Distribution
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress:
        - {IpProtocol: tcp, FromPort: 443, ToPort: 443, CidrIp: 0.0.0.0/0}'
rg_org_case "a CloudFormation open item beside a prefix-list item is still reported"         yes infra/t.yaml 'Resources:
  Cdn:
    Type: AWS::CloudFront::Distribution
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 443
          ToPort: 443
          CidrIp: 0.0.0.0/0
        - IpProtocol: tcp
          FromPort: 443
          ToPort: 443
          SourcePrefixListId: pl-3b927c52'

# ---------------------------------------------------------------------------
# P-606 mutants: a metadata_options block belongs to ITS resource.
# ---------------------------------------------------------------------------
rg_imds_case() {   # <description> <expected locations, space-terminated, or "none"> <file> <content>
  local d out; d="$(mktemp -d)"
  printf '%s\n' "$4" | rg_put "$d" "$3"
  out="$(rg_records "$(rg 606)" "$d" | sed -n '/^REC|WARN|P-606 Instance metadata service/,/^REC|/p' | sed -n 's/^FINDING://p' | sed "s#^$d/##" | LC_ALL=C sort | tr '\n' ' ')"
  [[ -n "$out" ]] || out="none"
  assert "P-606 $1" "$out" "$2"
  rm -rf "$d"
}
rg_imds_case "required tokens and one hop pass" none infra/a.tf 'resource "aws_instance" "a" {
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
}'
rg_imds_case "two resources in one file: only the unhardened one is reported" "infra/a.tf:6 " infra/a.tf 'resource "aws_instance" "good" {
  metadata_options {
    http_tokens = "required"
  }
}
resource "aws_instance" "bad" {
  ami = "x"
}
resource "aws_instance" "good2" {
  metadata_options {
    http_tokens = "required"
  }
}'
rg_imds_case "a metadata_options block does not leak into the next resource" "infra/a.tf:6 " infra/a.tf 'resource "aws_instance" "good" {
  metadata_options {
    http_tokens = "required"
  }
}
resource "aws_launch_template" "none" {
  name = "x"
}'
rg_imds_case "http_tokens optional is reported at its line" "infra/a.tf:4 " infra/a.tf 'resource "aws_instance" "a" {
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}'
rg_imds_case "http_tokens left out of the block is reported at the block" "infra/a.tf:2 " infra/a.tf 'resource "aws_instance" "a" {
  metadata_options {
    http_endpoint = "enabled"
  }
}'
rg_imds_case "a hop limit of 2 is reported at its line" "infra/a.tf:4 " infra/a.tf 'resource "aws_instance" "a" {
  metadata_options {
    http_tokens = "required"
    http_put_response_hop_limit = 2
  }
}'
rg_imds_case "a hop limit of 1 is clean" none infra/a.tf 'resource "aws_instance" "a" {
  metadata_options {
    http_tokens = "required"
    http_put_response_hop_limit = 1
  }
}'
rg_imds_case "a disabled endpoint needs no token setting and no hop limit" none infra/a.tf 'resource "aws_instance" "a" {
  metadata_options {
    http_endpoint = "disabled"
    http_tokens = "optional"
    http_put_response_hop_limit = 5
  }
}'
rg_imds_case "variables are not guessed at" none infra/a.tf 'resource "aws_instance" "a" {
  metadata_options {
    http_tokens = var.tokens
    http_put_response_hop_limit = var.hops
  }
}'
rg_imds_case "a dynamic metadata_options block is skipped" none infra/a.tf 'resource "aws_launch_template" "a" {
  dynamic "metadata_options" {
    for_each = var.m
    content {
      http_tokens = metadata_options.value
    }
  }
}'
rg_imds_case "other resource types are not instances" none infra/a.tf 'resource "aws_s3_bucket" "b" {
  bucket = "x"
}
resource "aws_security_group" "g" {
  name = "g"
}'
rg_imds_case "a launch configuration without the block is reported" "infra/a.tf:1 " infra/a.tf 'resource "aws_launch_configuration" "lc" {
  image_id = "x"
}'
rg_imds_case "a heredoc holding braces does not end the resource early" "infra/a.tf:1 " infra/a.tf 'resource "aws_instance" "a" {
  user_data = <<-EOT
    echo "}"
    echo "metadata_options {"
  EOT
}'
rg_imds_case "CloudFormation: an Instance with no MetadataOptions is reported at its Type line" "infra/t.yaml:3 " infra/t.yaml 'Resources:
  A:
    Type: AWS::EC2::Instance
    Properties:
      ImageId: x'
rg_imds_case "CloudFormation: HttpTokens optional is reported" "infra/t.yaml:7 " infra/t.yaml 'Resources:
  A:
    Type: AWS::EC2::Instance
    Properties:
      ImageId: x
      MetadataOptions:
        HttpTokens: optional'
rg_imds_case "CloudFormation: a launch template reads MetadataOptions under LaunchTemplateData" none infra/t.yaml 'Resources:
  A:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        MetadataOptions:
          HttpTokens: required
          HttpPutResponseHopLimit: 1'
rg_imds_case "CloudFormation: two resources, each judged by its own block" "infra/t.yaml:8 " infra/t.yaml 'Resources:
  Good:
    Type: AWS::EC2::Instance
    Properties:
      MetadataOptions:
        HttpTokens: required
  Bad:
    Type: AWS::AutoScaling::LaunchConfiguration
    Properties:
      ImageId: x'
rg_imds_case "CloudFormation: an HttpTokens that is a reference is not guessed at" none infra/t.yaml 'Resources:
  A:
    Type: AWS::EC2::Instance
    Properties:
      MetadataOptions:
        HttpTokens: !Ref Tokens'

rg_egress_case() {   # <description> <expect yes|no> <file> <content>
  local d out; d="$(mktemp -d)"
  printf '%s\n' "$4" | rg_put "$d" "$3"
  out="$(run_check_output "$(rg 606)" "$d")"
  assert "P-606 $1" "$(rg_has "$out" WARN "Unrestricted egress")" "$2"
  rm -rf "$d"
}
rg_egress_case "an all-protocol egress to 0.0.0.0/0 is flagged" yes infra/a.tf 'resource "aws_security_group" "a" {
  egress {
    from_port = 0
    to_port = 0
    protocol = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}'
rg_egress_case "an all-protocol egress to ::/0 is flagged" yes infra/a.tf 'resource "aws_security_group" "a" {
  egress {
    protocol = "-1"
    ipv6_cidr_blocks = ["::/0"]
  }
}'
rg_egress_case "an egress of protocol all is flagged" yes infra/a.tf 'resource "aws_security_group_rule" "a" {
  type = "egress"
  protocol = "all"
  cidr_blocks = ["0.0.0.0/0"]
}'
rg_egress_case "an egress to the world on HTTPS only is clean" no infra/a.tf 'resource "aws_security_group" "a" {
  egress {
    from_port = 443
    to_port = 443
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}'
rg_egress_case "an all-protocol egress inside a private range is clean" no infra/a.tf 'resource "aws_security_group" "a" {
  egress {
    protocol = "-1"
    cidr_blocks = ["10.0.0.0/8"]
  }
}'
rg_egress_case "an all-protocol ingress from the world is not an egress" no infra/a.tf 'resource "aws_security_group" "a" {
  ingress {
    protocol = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}'
rg_egress_case "an egress rule resource with ip_protocol -1 and cidr_ipv4 is flagged" yes infra/a.tf 'resource "aws_vpc_security_group_egress_rule" "a" {
  cidr_ipv4 = "0.0.0.0/0"
  ip_protocol = "-1"
}'
rg_egress_case "a variable protocol is not guessed at" no infra/a.tf 'resource "aws_security_group_rule" "a" {
  type = "egress"
  protocol = var.p
  cidr_blocks = ["0.0.0.0/0"]
}'
rg_egress_case "CloudFormation SecurityGroupEgress with IpProtocol -1 to 0.0.0.0/0 is flagged" yes infra/t.yaml 'Resources:
  G:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupEgress:
        - IpProtocol: -1
          CidrIp: 0.0.0.0/0'
rg_egress_case "CloudFormation egress to 0.0.0.0/0 on tcp 443 is clean" no infra/t.yaml 'Resources:
  G:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupEgress:
        - IpProtocol: tcp
          FromPort: 443
          ToPort: 443
          CidrIp: 0.0.0.0/0'
rg_egress_case "a standalone CloudFormation egress resource is flagged" yes infra/t.yaml 'Resources:
  E:
    Type: AWS::EC2::SecurityGroupEgress
    Properties:
      GroupId: sg-1
      IpProtocol: -1
      CidrIp: 0.0.0.0/0'


# ---------------------------------------------------------------------------
# Review round. P-604: statement state must not drift across statements, and the one-line command forms (shell
# quoting, backslash escapes, an omitted family, add rule) are read, not blanked. A file selected for its input or
# forward hook in which no base chain could be parsed is not judgeable: Parser coverage, never a PASS.
# ---------------------------------------------------------------------------
rg_nft_case "a vmap rule followed by a bare accept on the next line still reports the unconditional accept" "P-604 Unconditional accept," ring2.nft \
  'table inet ring2 {
  chain input {
    type filter hook input priority filter; policy drop;
    ip saddr vmap { 192.0.2.1 : drop, 192.0.2.2 : accept }
    accept
  }
}'
rg_nft_case "a set rule followed by a bare accept on the next line still reports the unconditional accept" "P-604 Unconditional accept," ring2.nft \
  'table inet ring2 {
  chain input {
    type filter hook input priority filter; policy drop;
    ip saddr { 192.0.2.0/24 } tcp dport 22 accept
    accept
  }
}'
rg_nft_case "a multi-line set rule that ends in accept is conditional and passes" "" ring2.nft \
  'table inet ring2 {
  chain input {
    type filter hook input priority filter; policy drop;
    ip saddr {
      192.0.2.1,
      192.0.2.2
    } accept
  }
  chain forward { type filter hook forward priority filter; policy drop; }
}'
rg_nft_case "a bare accept after a rule with a set on its own line is still reported" "P-604 Unconditional accept," ring2.nft \
  'table inet ring2 {
  chain input {
    type filter hook input priority filter; policy drop;
    ip saddr {
      192.0.2.1,
      192.0.2.2
    } accept
    accept
  }
}'

RG_CMD_DROP="nft add chain inet filter input '{ type filter hook input priority 0; policy drop; }'
nft add chain inet filter forward '{ type filter hook forward priority 0; policy drop; }'"
rg_nft_case "command line, single-quoted body, policy accept" "P-604 Base chain default policy," fw.sh \
  "nft add chain inet filter input '{ type filter hook input priority 0; policy accept; }'"
rg_nft_case "command line, double-quoted body, policy accept" "P-604 Base chain default policy," fw.sh \
  'nft add chain inet filter input "{ type filter hook input priority 0; policy accept; }"'
rg_nft_case "command line, backslash-escaped braces and semicolons, policy accept" "P-604 Base chain default policy," fw.sh \
  'nft add chain inet filter input \{ type filter hook input priority 0\; policy accept\; \}'
rg_nft_case "command line with sudo, a path and a flag" "P-604 Base chain default policy," fw.sh \
  "sudo /usr/sbin/nft -f /dev/null; sudo /usr/sbin/nft add chain inet filter input '{ type filter hook input priority 0; policy accept; }'"
rg_nft_case "command line with the family omitted (defaults to ip), policy accept" "P-604 Base chain default policy," fw.sh \
  "nft add chain filter input '{ type filter hook input priority 0; policy accept; }'"
rg_nft_case "command line with the family omitted and policy drop leaves IPv6 open" "P-604 Address-family coverage," fw.sh \
  "nft add chain filter input '{ type filter hook input priority 0; policy drop; }'"
rg_nft_case "command lines with policy drop in inet pass clean" "" fw.sh "$RG_CMD_DROP"
rg_nft_case "command line: add rule inet filter input accept is an unconditional accept" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_DROP
nft add rule inet filter input accept"
rg_nft_case "command line: add rule with a counter accept is an unconditional accept" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_DROP
nft add rule inet filter input counter accept"
rg_nft_case "command line: add rule with a match and accept is conditional" "" fw.sh \
  "$RG_CMD_DROP
nft add rule inet filter input tcp dport 22 accept"
rg_nft_case "command line: a bare accept on an output chain is not judged" "" fw.sh \
  "$RG_CMD_DROP
nft add chain inet filter output '{ type filter hook output priority 0; policy accept; }'
nft add rule inet filter output accept"

# A file picked for `hook input` in which no base chain could be read is not judgeable.
rg_nochain_case() {   # <description> <file name> <content>
  local d out; d="$(mktemp -d)"; printf '%s\n' "$3" | rg_put "$d" "firewall/$2"
  out="$(run_check_output "$(rg 604)" "$d")"
  assert "P-604 $1: Parser coverage is reported" "$(rg_has "$out" WARN "Parser coverage")" "yes"
  assert "P-604 $1: no nftables PASS" "$(rg_has "$out" PASS "nftables base chains")" "no"
  rm -rf "$d"
}
rg_nochain_case "a chain header the parser cannot read (stray text, no braces)" stray.nft 'type filter hook input priority 0; policy accept;'
rg_nochain_case "a command whose family is a shell variable" broken.sh 'nft add chain "$FAM" filter input '"'"'{ type filter hook input priority 0; policy drop; }'"'"''
rg_nochain_case "a command whose table is a shell variable" broken.sh 'nft add chain inet "$TABLE" input '"'"'{ type filter hook input priority 0; policy drop; }'"'"''


# ---------------------------------------------------------------------------
# Review round. P-606 and P-605: a file picked for a resource it then does not read must not end in a PASS.
# (a) quoted keys and values in YAML, (b) JSON templates are not judgeable, (c) every parser counts what it judged,
# (d) YAML block sequences whose dashes sit at the parent key's indentation, (e) origin-binding evidence counts only
# where it binds: a prefix list inside an ingress rule, a header condition inside a listener rule.
# ---------------------------------------------------------------------------
rg_cf_case() {   # <check id> <description> <label> <expect WARN yes|no> <file> <content>
  local d out; d="$(mktemp -d)"; printf '%s\n' "$6" | rg_put "$d" "$5"
  out="$(run_check_output "$(rg "$1")" "$d")"
  assert "P-$1 $2" "$(rg_has "$out" WARN "$3")" "$4"
  rm -rf "$d"
}
rg_nopass_case() {   # <check id> <description> <pass label> <file> <content>: Parser coverage WARN, no PASS for the site
  local d out; d="$(mktemp -d)"; printf '%s\n' "$5" | rg_put "$d" "$4"
  out="$(run_check_output "$(rg "$1")" "$d")"
  assert "P-$1 $2: Parser coverage is reported" "$(rg_has "$out" WARN "Parser coverage")" "yes"
  assert "P-$1 $2: no PASS for the site" "$(rg_has "$out" PASS "$3")" "no"
  rm -rf "$d"
}
IMDS_MISSING_YAML=$'Resources:\n  Web:\n    Type: %s\n    Properties:\n      ImageId: ami-1\n'
rg_cf_case 606 "single-quoted Type value, no MetadataOptions, is reported" "Instance metadata service" yes tpl/web.yaml \
  "$(printf "$IMDS_MISSING_YAML" "'AWS::EC2::Instance'")"
rg_cf_case 606 "double-quoted Type value, no MetadataOptions, is reported" "Instance metadata service" yes tpl/web.yaml \
  "$(printf "$IMDS_MISSING_YAML" '"AWS::EC2::Instance"')"
rg_cf_case 606 "quoted keys and values: HttpTokens optional is reported" "Instance metadata service" yes tpl/web.yaml \
$'Resources:
  Web:
    "Type": "AWS::EC2::Instance"
    "Properties":
      "MetadataOptions":
        "HttpTokens": "optional"'
rg_cf_case 606 "quoted keys and values: HttpTokens required is clean" "Instance metadata service" no tpl/web.yaml \
$'Resources:
  Web:
    "Type": "AWS::EC2::Instance"
    "Properties":
      "MetadataOptions":
        "HttpTokens": "required"
        "HttpPutResponseHopLimit": "1"'
rg_cf_case 606 "quoted launch template with HttpPutResponseHopLimit 3 is reported" "Instance metadata service" yes tpl/lt.yaml \
$'Resources:
  LT:
    Type: "AWS::EC2::LaunchTemplate"
    Properties:
      LaunchTemplateData:
        MetadataOptions:
          HttpTokens: "required"
          HttpPutResponseHopLimit: "3"'
rg_nopass_case 606 "a JSON template with an instance and no MetadataOptions is not judgeable" "Instance metadata service" tpl/web.json \
'{"Resources":{"Web":{"Type":"AWS::EC2::Instance","Properties":{"ImageId":"ami-1"}}}}'
rg_nopass_case 606 "a pretty-printed JSON template is not judgeable either" "Instance metadata service" tpl/web.json \
$'{\n  "Resources": {\n    "Web": {\n      "Type": "AWS::EC2::Instance",\n      "Properties": {\n        "ImageId": "ami-1"\n      }\n    }\n  }\n}'
rg_nopass_case 606 "a resource declaration the parser does not read (single-quoted type)" "Instance metadata service" infra/main.tf \
"resource 'aws_instance' \"web\" {
  ami = \"ami-1\"
}"
rg_nopass_case 606 "a JSON template with a security group egress list is not judgeable" "Unrestricted egress" tpl/sg.json \
'{"Resources":{"SG":{"Type":"AWS::EC2::SecurityGroup","Properties":{"SecurityGroupEgress":[{"IpProtocol":"-1","CidrIp":"0.0.0.0/0"}]}}}}'
rg_cf_case 606 "a quoted SecurityGroupEgress key is read: every protocol to the world is reported" "Unrestricted egress" yes tpl/sg.yaml \
$'Resources:\n  SG:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      "SecurityGroupEgress":\n        - "IpProtocol": "-1"\n          "CidrIp": "0.0.0.0/0"'
rg_cf_case 606 "a quoted SecurityGroupEgress key is read: tcp to a private range is clean" "Unrestricted egress" no tpl/sg.yaml \
$'Resources:\n  SG:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      "SecurityGroupEgress":\n        - "IpProtocol": "tcp"\n          "CidrIp": "10.0.0.0/8"'

# Zero-indent block sequences: the dashes sit at the key's own indentation.
SG_ZERO=$'Resources:\n  SG:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      GroupDescription: x\n      %s:\n      - IpProtocol: %s\n        CidrIp: %s\n'
rg_cf_case 606 "zero-indent SecurityGroupEgress with every protocol to the world is reported" "Unrestricted egress" yes tpl/sg.yaml \
  "$(printf "$SG_ZERO" SecurityGroupEgress -1 0.0.0.0/0)"
rg_cf_case 606 "zero-indent SecurityGroupEgress limited to tcp is clean" "Unrestricted egress" no tpl/sg.yaml \
  "$(printf "$SG_ZERO" SecurityGroupEgress tcp 10.0.0.0/8)"
rg_cf_case 606 "zero-indent SecurityGroupEgress, second item opens the world" "Unrestricted egress" yes tpl/sg.yaml \
$'Resources:\n  SG:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      SecurityGroupEgress:\n      - IpProtocol: tcp\n        CidrIp: 10.0.0.0/8\n      - IpProtocol: -1\n        CidrIp: 0.0.0.0/0\n      Tags:\n      - Key: a\n        Value: b'

CF_EDGE=$'Resources:\n  Dist:\n    Type: AWS::CloudFront::Distribution\n  SG:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      GroupDescription: x\n      SecurityGroupIngress:\n      - IpProtocol: tcp\n        FromPort: %s\n        ToPort: %s\n        %s: %s\n'
rg_cf_case 605 "zero-indent SecurityGroupIngress open on 443 behind CloudFront is reported" "Origin reachable without the edge" yes tpl/origin.yaml \
  "$(printf "$CF_EDGE" 443 443 CidrIp 0.0.0.0/0)"
rg_cf_case 605 "zero-indent SecurityGroupIngress from a prefix list is not open" "Origin reachable without the edge" no tpl/origin.yaml \
  "$(printf "$CF_EDGE" 443 443 SourcePrefixListId pl-3b927c52)"
rg_cf_case 605 "zero-indent SecurityGroupIngress open on 22 only is not P-605's" "Origin reachable without the edge" no tpl/origin.yaml \
  "$(printf "$CF_EDGE" 22 22 CidrIp 0.0.0.0/0)"
rg_nopass_case 605 "a JSON security group with an ingress list is not judgeable" "Origin reachable without the edge" tpl/origin.json \
'{"Resources":{"Dist":{"Type":"AWS::CloudFront::Distribution"},"SG":{"Type":"AWS::EC2::SecurityGroup","Properties":{"SecurityGroupIngress":[{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"CidrIp":"0.0.0.0/0"}]}}}}'
rg_cf_case 605 "a quoted SecurityGroupIngress key is read: open 443 behind CloudFront is reported" "Origin reachable without the edge" yes tpl/origin.yaml \
$'Resources:\n  Dist:\n    Type: AWS::CloudFront::Distribution\n  SG:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      "SecurityGroupIngress":\n        - IpProtocol: tcp\n          FromPort: 443\n          ToPort: 443\n          CidrIp: 0.0.0.0/0'
rg_nopass_case 605 "an inline flow SecurityGroupIngress list is not judgeable" "Origin reachable without the edge" tpl/origin.yaml \
$'Resources:\n  Dist:\n    Type: AWS::CloudFront::Distribution\n  SG:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 443, ToPort: 443, CidrIp: 0.0.0.0/0}]'

# Origin-binding evidence counts only where it binds.
EDGE_TF='resource "aws_cloudfront_distribution" "d" {
  enabled = true
}
resource "aws_vpc_security_group_ingress_rule" "web" {
  security_group_id = "sg-1"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}'
rg_org2_case() {   # <description> <expect WARN yes|no> <content> [<second file content>]
  local d out; d="$(mktemp -d)"; printf '%s\n' "$3" | rg_put "$d" infra/main.tf
  [[ -n "${4:-}" ]] && printf '%s\n' "$4" | rg_put "$d" infra/other.tf
  out="$(run_check_output "$(rg 605)" "$d")"
  assert "P-605 $1" "$(rg_has "$out" WARN "Origin reachable without the edge")" "$2"
  rm -rf "$d"
}
rg_org2_case "an open 443 ingress and nothing else is reported" yes "$EDGE_TF"
rg_org2_case "a prefix_list_ids on an egress block does not bind the origin" yes "$EDGE_TF" \
'resource "aws_security_group" "app" {
  name = "app"
  egress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = ["pl-63a5400a"]
  }
}'
rg_org2_case "an AWS managed prefix list data source alone does not bind the origin" yes "$EDGE_TF" \
'data "aws_ec2_managed_prefix_list" "cloudfront" {
  name = "com.amazonaws.global.cloudfront.origin-facing"
}'
rg_org2_case "an http_header_name in an unrelated resource does not bind the origin" yes "$EDGE_TF" \
'resource "aws_apigatewayv2_route" "r" {
  api_id = "a"
  http_header_name = "x-test"
}'
rg_org2_case "a CloudFront custom_header alone does not bind the origin (the origin must check it)" yes "$EDGE_TF
resource \"aws_cloudfront_distribution\" \"e\" {
  origin {
    custom_header {
      name  = \"X-Origin-Verify\"
      value = \"s\"
    }
  }
}"
rg_org2_case "a listener rule that checks the header does not make the open rule safe: it is reported as unproven" yes "$EDGE_TF" \
'resource "aws_lb_listener_rule" "secret" {
  listener_arn = "arn:l"
  condition {
    http_header {
      http_header_name = "X-Origin-Verify"
      values           = ["secret"]
    }
  }
}'
rg_org2_case "a prefix list inside an ingress rule binds the origin (no open rule)" no \
'resource "aws_cloudfront_distribution" "d" {
  enabled = true
}
resource "aws_vpc_security_group_ingress_rule" "from_cf" {
  security_group_id = "sg-1"
  prefix_list_id    = data.aws_ec2_managed_prefix_list.cloudfront.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}'
rg_org2_case "a prefix list inside a security group ingress block binds the origin (no open rule)" no \
'resource "aws_cloudfront_distribution" "d" {
  enabled = true
}
resource "aws_security_group" "origin" {
  ingress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = ["pl-3b927c52"]
  }
}'
# The coexistence message says a binding exists elsewhere and was not shown to protect the open rule.
rg_org_msg="$(mktemp -d)"; printf '%s\n' "$EDGE_TF" | rg_put "$rg_org_msg" infra/main.tf
printf '%s\n' 'resource "aws_lb_listener_rule" "secret" {
  condition {
    http_header {
      http_header_name = "X-Origin-Verify"
    }
  }
}' | rg_put "$rg_org_msg" infra/lb.tf
assert "P-605 when an open rule coexists with a binding elsewhere, the message says the binding was not shown to protect it" \
  "$(run_check_output "$(rg 605)" "$rg_org_msg" | grep -c 'RESULT:WARN:P-605 Origin reachable without the edge')" "1"
assert "P-605 ... and the record is a WARN, never the bound PASS" \
  "$(rg_has "$(run_check_output "$(rg 605)" "$rg_org_msg")" PASS "Origin reachable without the edge")" "no"
rg_org_full="$(_HARNESS_FIXTURE="$rg_org_msg" _HARNESS_CHECK="$(rg 605)" bash --noprofile --norc <<'RGMSG' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf 'REC|%s|%s|%s\n' "$1" "$2" "$3"; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
RGMSG
)"
assert "P-605 ... naming a binding elsewhere" "$(printf '%s\n' "$rg_org_full" | grep -c 'binding exists elsewhere')" "1"
rm -rf "$rg_org_msg"


# Sweep: the forwarded-header parser read a quoted forwardedHeaders key as no key at all, and a zero-indent or flow
# YAML mapping as no mapping, so each of these passed in silence.
rg_fwd_case "Traefik YAML with a quoted forwardedHeaders key and insecure true"      yes traefik.yml $'entryPoints:\n  web:\n    "forwardedHeaders":\n      "insecure": true'
rg_fwd_case "Traefik YAML trustedIPs as a zero-indent sequence of 0.0.0.0/0"         yes traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders:\n      trustedIPs:\n      - 0.0.0.0/0'
rg_fwd_case "Traefik YAML trustedIPs with a quoted 0.0.0.0/0"                        yes traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders:\n      trustedIPs:\n        - "0.0.0.0/0"'
rg_fwd_case "Traefik YAML flow mapping forwardedHeaders: {insecure: true}"           yes traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders: {insecure: true}'
rg_fwd_case "Traefik YAML quoted flow mapping"                                       yes traefik.yml $'entryPoints:\n  web:\n    "forwardedHeaders": {"insecure": true}'
rg_fwd_case "Traefik YAML trustedIPs with a private range only is clean"            no  traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders:\n      trustedIPs:\n      - 10.0.0.0/8'
rg_fwd_case "Traefik YAML flow mapping with insecure false is clean"                no  traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders: {insecure: false}'
rg_fwd_case "Traefik TOML with a quoted table segment"                              yes traefik.toml $'[entryPoints."web".forwardedHeaders]\n  insecure = true'

# ---------------------------------------------------------------------------
# Second review round, P-604. (1) A chain mentioned again is merged, never overwritten: a later command that names the
# chain without a hook keeps the hook, one without a policy keeps the policy, and a chain defined in a block is the
# same chain as one named by a command. (2) A line holds several commands (; && || | and redirections) and a rule
# carries decorations (position, index, handle, a trailing comment or counter). (3) Every `hook input` or
# `hook forward` outside a comment is a candidate; more candidates than chains judged is Parser coverage, never a pass.
# (6) A JSON ruleset is not parsed: it is not judgeable.
# ---------------------------------------------------------------------------
RG_CMD_IN="nft add chain inet filter input '{ type filter hook input priority 0; policy drop; }'"
RG_CMD_FW="nft add chain inet filter forward '{ type filter hook forward priority 0; policy drop; }'"
RG_BLK_IN='table inet filter {
  chain input { type filter hook input priority filter; policy drop; }
}'
rg_nft_case "a later command naming the chain without a hook keeps the hook: its policy accept is judged" "P-604 Base chain default policy," fw.sh \
  "$RG_CMD_IN
nft chain inet filter input '{ policy accept; }'"
rg_nft_case "a later command that only sets policy drop keeps the hook and makes the chain clean" "" fw.sh \
  "nft add chain inet filter input '{ type filter hook input priority 0; policy accept; }'
nft chain inet filter input '{ policy drop; }'"
rg_nft_case "a later command that restates the hook without a policy keeps policy drop" "" fw.sh \
  "$RG_CMD_IN
nft chain inet filter input '{ type filter hook input priority 0; }'"
rg_nft_case "a chain defined in a block and changed to policy accept by a later command is judged as accept" "P-604 Base chain default policy," rules.sh \
  "$RG_BLK_IN
nft chain inet filter input '{ policy accept; }'"
rg_nft_case "a chain defined in a block with policy accept and set to drop by a later command is clean" "" rules.sh \
  "table inet filter {
  chain input { type filter hook input priority filter; policy accept; }
}
nft chain inet filter input '{ policy drop; }'"
rg_nochain_case "a policy change naming a chain whose hook is unknown" chg.sh "$RG_CMD_FW
nft chain inet filter input '{ policy accept; }'"

rg_nft_case "a chain command and a rule command joined by && are both read" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_IN && nft add rule inet filter input accept"
rg_nft_case "a chain command and a rule command joined by ; are both read" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_IN; nft add rule inet filter input accept"
rg_nft_case "a rule followed by || true is still a bare accept" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_IN
nft add rule inet filter input accept || true"
rg_nft_case "a rule piped to a reader is still a bare accept" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_IN
nft add rule inet filter input accept | tee /dev/null"
rg_nft_case "a rule with its output redirected is still a bare accept" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_IN
nft add rule inet filter input accept > /dev/null 2>&1"
rg_nft_case "position N before a bare accept does not hide it" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_IN
nft insert rule inet filter input position 3 accept"
rg_nft_case "index N before a bare accept does not hide it" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_IN
nft insert rule inet filter input index 0 accept"
rg_nft_case "handle N before a bare accept does not hide it" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_IN
nft replace rule inet filter input handle 7 accept"
rg_nft_case "a trailing comment after a bare accept does not hide it (command form)" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_IN
nft add rule inet filter input accept comment \"open\""
rg_nft_case "a trailing counter after a bare accept does not hide it (command form)" "P-604 Unconditional accept," fw.sh \
  "$RG_CMD_IN
nft add rule inet filter input accept counter"
rg_nft_case "a trailing comment after a bare accept does not hide it (block form)" "P-604 Unconditional accept," ring2.nft \
  'table inet ring2 {
  chain input {
    type filter hook input priority filter; policy drop;
    accept comment "temporary"
  }
}'
rg_nft_case "notrack before a bare accept does not hide it" "P-604 Unconditional accept," ring2.nft \
  'table inet ring2 {
  chain input {
    type filter hook input priority filter; policy drop;
    notrack accept
  }
}'
rg_nft_case "meta mark set before a bare accept does not hide it" "P-604 Unconditional accept," ring2.nft \
  'table inet ring2 {
  chain input {
    type filter hook input priority filter; policy drop;
    meta mark set 0x1 accept
  }
}'
rg_nft_case "a named counter before a bare accept does not hide it" "P-604 Unconditional accept," ring2.nft \
  'table inet ring2 {
  chain input {
    type filter hook input priority filter; policy drop;
    counter name seen accept
  }
}'
rg_nft_case "meta mark set after a match is still conditional" "" ring2.nft \
  'table inet ring2 {
  chain input {
    type filter hook input priority filter; policy drop;
    ip saddr 192.0.2.1 meta mark set 0x1 accept
  }
}'
rg_nft_case "a conditional accept with position and a comment is still conditional" "" fw.sh \
  "$RG_CMD_IN
nft insert rule inet filter input position 3 tcp dport 22 accept comment \"ssh\""
rg_nft_case "a bare accept added by command to a block-defined chain is judged" "P-604 Unconditional accept," rules.sh \
  "$RG_BLK_IN
nft add rule inet filter input accept"
rg_nft_case "a rule added by command to a regular chain is not an input accept" "" fw.sh \
  "$RG_CMD_IN
nft add chain inet filter mychain '{ }'
nft add rule inet filter mychain accept"
rg_nochain_case "a bare accept added to a chain this file never defines" acc.sh "$RG_CMD_FW
nft add rule inet filter input accept"

rg_nochain_case "a stray hook line beside a good chain (judged 1 of 2)" stray2.nft "$RG_BLK_IN
type filter hook forward priority 0; policy accept;"
rg_nochain_case "a command whose family is a shell variable beside a good chain" var.sh "$RG_CMD_IN
nft add chain \"\$FAM\" filter forward '{ type filter hook forward priority 0; policy drop; }'"
rg_nft_case "a hook named only in a comment is not a candidate" "" ring2.nft \
  "# type filter hook forward priority 0; policy accept;
$(rg_nft_wrap inet "$RG_COOKBOOK_INPUT")
# chain forward { type filter hook forward priority 0; }"
rg_nft_case "the same chain's hook restated by a later command is one chain, not an unjudged one" "" fw.sh \
  "$RG_CMD_IN
nft chain inet filter input '{ type filter hook input priority 0; policy drop; }'"

RG_NFT_JSON='{"nftables":[{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}'
rg_nochain_case "an nft JSON ruleset (compact) is not judgeable" ruleset.json "$RG_NFT_JSON"
rg_nochain_case "an nft JSON ruleset (pretty-printed forward hook) is not judgeable" ruleset.json \
'{
  "nftables": [
    {
      "chain": {
        "family": "inet",
        "name": "forward",
        "hook": "forward",
        "policy": "drop"
      }
    }
  ]
}'
rg_json_none="$(mktemp -d)"
printf '%s\n' '{"name":"x","scripts":{"hook":"run"}}' | rg_put "$rg_json_none" firewall/package.json
assert "P-604 a JSON file with no hook input or forward is not selected (no Parser coverage)" \
  "$(rg_has "$(run_check_output "$(rg 604)" "$rg_json_none")" WARN "Parser coverage")" "no"
rm -rf "$rg_json_none"

# ---------------------------------------------------------------------------
# Second review round, P-605 and P-606. (4) What is counted as judged is a rule that was read, never a resource header:
# a security group whose rules sit in a list assignment or a dynamic block has candidates and no judged rule, so it is
# Parser coverage. (5) A Traefik flow mapping is read whatever it holds and wherever it closes. (6) A JSON file that
# names a resource the parser cannot read in JSON is not judgeable, Terraform JSON as much as CloudFormation JSON.
# ---------------------------------------------------------------------------
rg_noparse_case() {   # <check id> <description> <file> <content>: no Parser coverage WARN
  local d out; d="$(mktemp -d)"; printf '%s\n' "$4" | rg_put "$d" "$3"
  out="$(run_check_output "$(rg "$1")" "$d")"
  assert "P-$1 $2: no Parser coverage" "$(rg_has "$out" WARN "Parser coverage")" "no"
  rm -rf "$d"
}
RG_EDGE_HDR='resource "aws_cloudfront_distribution" "d" {
  enabled = true
}'
RG_SG_LIST='resource "aws_security_group" "origin" {
  name = "origin"
  %s = [
    {
      from_port   = 443
      to_port     = 443
      protocol    = "%s"
      cidr_blocks = ["0.0.0.0/0"]
    }
  ]
}'
RG_SG_DYN='resource "aws_security_group" "origin" {
  name = "origin"
  dynamic "%s" {
    for_each = var.rules
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}'
rg_nopass_case 605 "ingress as a list assignment on a security group is not judgeable" "Origin reachable without the edge" infra/main.tf \
  "$RG_EDGE_HDR
$(printf "$RG_SG_LIST" ingress tcp)"
rg_nopass_case 605 "a dynamic ingress block is not judgeable" "Origin reachable without the edge" infra/main.tf \
  "$RG_EDGE_HDR
$(printf "$RG_SG_DYN" ingress)"
rg_nopass_case 606 "egress as a list assignment on a security group is not judgeable" "Unrestricted egress" infra/main.tf \
  "$(printf "$RG_SG_LIST" egress -1)"
rg_nopass_case 606 "a dynamic egress block is not judgeable" "Unrestricted egress" infra/main.tf \
  "$(printf "$RG_SG_DYN" egress)"
rg_noparse_case 605 "a readable nested ingress block is judged" infra/main.tf "$RG_EDGE_HDR
resource \"aws_security_group\" \"origin\" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = \"tcp\"
    cidr_blocks = [\"10.0.0.0/8\"]
  }
}"
rg_noparse_case 605 "a security group with no rules is judged (nothing to judge)" infra/main.tf "$RG_EDGE_HDR
resource \"aws_security_group\" \"origin\" {
  name = \"origin\"
}"
rg_noparse_case 605 "a network ACL with ingress blocks is not a security group" infra/main.tf "$RG_EDGE_HDR
resource \"aws_network_acl\" \"n\" {
  ingress {
    rule_no = 100
    action  = \"allow\"
  }
}"
rg_noparse_case 606 "a readable nested egress block is judged" infra/main.tf \
'resource "aws_security_group" "a" {
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}'
rg_noparse_case 606 "a standalone rule resource that is read is judged" infra/main.tf \
'resource "aws_security_group_rule" "r" {
  type        = "egress"
  from_port   = 443
  to_port     = 443
  protocol    = "tcp"
  cidr_blocks = ["10.0.0.0/8"]
}'

# (5) Traefik flow mappings: any key inside the braces, and a mapping that spans lines.
rg_fwd_case "Traefik YAML flow mapping with trustedIPs 0.0.0.0/0"                    yes traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders: {trustedIPs: ["0.0.0.0/0"]}'
rg_fwd_case "Traefik YAML flow mapping with trustedIPs ::/0"                         yes traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders: { trustedIPs: [::/0] }'
rg_fwd_case "Traefik YAML flow mapping with insecure true after another key"         yes traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders: { trustedIPs: [], insecure: true }'
rg_fwd_case "Traefik YAML flow mapping that spans lines, insecure true"              yes traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders: {\n      insecure: true\n    }'
rg_fwd_case "Traefik YAML flow mapping that spans lines, trustedIPs 0.0.0.0/0"       yes traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders: {\n      trustedIPs: [\n        "0.0.0.0/0"\n      ]\n    }'
rg_fwd_case "Traefik YAML flow mapping that spans lines, flush-left closing brace"   yes traefik.yml $'forwardedHeaders: {\ninsecure: true\n}'
rg_fwd_case "Traefik JSON forwardedHeaders object that spans lines"                  yes traefik.json $'{\n  "entryPoints": {\n    "web": {\n      "forwardedHeaders": {\n        "insecure": true\n      }\n    }\n  }\n}'
rg_fwd_case "Traefik TOML inline table forwardedHeaders"                             yes traefik.toml $'[entryPoints.web]\n  forwardedHeaders = { insecure = true }'
rg_fwd_case "Traefik YAML flow mapping with private trustedIPs and insecure false"   no  traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders: {insecure: false, trustedIPs: ["10.0.0.0/8"]}'
rg_fwd_case "Traefik YAML spanning flow mapping with insecure false is clean"        no  traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders: {\n      insecure: false\n    }'
rg_fwd_case "an insecure true after the flow mapping closes is not read"             no  traefik.yml $'entryPoints:\n  web:\n    forwardedHeaders: {\n      insecure: false\n    }\ntls:\n  options:\n    insecure: true'

# (6) Terraform JSON and the other JSON shapes.
rg_nopass_case 606 "Terraform JSON aws_instance with no metadata_options is not judgeable" "Instance metadata service" infra/main.tf.json \
'{"resource":{"aws_instance":{"web":{"ami":"ami-1"}}}}'
rg_nopass_case 606 "Terraform JSON aws_launch_template is not judgeable" "Instance metadata service" infra/main.tf.json \
$'{\n  "resource": {\n    "aws_launch_template": {\n      "lt": { "image_id": "ami-1" }\n    }\n  }\n}'
rg_nopass_case 606 "Terraform JSON aws_launch_configuration is not judgeable" "Instance metadata service" infra/main.tf.json \
'{"resource":{"aws_launch_configuration":{"lc":{"image_id":"ami-1"}}}}'
rg_nopass_case 606 "Terraform JSON security group with an open egress is not judgeable" "Unrestricted egress" infra/main.tf.json \
'{"resource":{"aws_security_group":{"a":{"egress":[{"protocol":"-1","from_port":0,"to_port":0,"cidr_blocks":["0.0.0.0/0"]}]}}}}'
rg_nopass_case 606 "Terraform JSON security group rule is not judgeable" "Unrestricted egress" infra/main.tf.json \
'{"resource":{"aws_security_group_rule":{"r":{"type":"egress","protocol":"-1","cidr_blocks":["0.0.0.0/0"]}}}}'
rg_nopass_case 605 "Terraform JSON security group with an open ingress is not judgeable" "Origin reachable without the edge" infra/main.tf.json \
'{"resource":{"aws_cloudfront_distribution":{"d":{"enabled":true}},"aws_security_group":{"o":{"ingress":[{"from_port":443,"to_port":443,"protocol":"tcp","cidr_blocks":["0.0.0.0/0"]}]}}}}'
rg_nopass_case 605 "Terraform JSON CloudFront distribution alone is not judgeable" "Origin reachable without the edge" infra/edge.tf.json \
'{"resource":{"aws_cloudfront_distribution":{"d":{"enabled":true}}}}'
# A Terraform resource declaration in a file that is not .tf (Terragrunt, a template, a heredoc in a script) is named
# but not read, so it is a candidate with nothing judged.
rg_nopass_case 606 "an aws_instance declaration in a .hcl file is not judgeable" "Instance metadata service" infra/stack.hcl \
'resource "aws_instance" "web" {
  ami = "ami-1"
}'
rg_nopass_case 606 "a security group declaration in a .template file is not judgeable" "Unrestricted egress" infra/sg.template \
'resource "aws_security_group" "a" {
  egress {
    protocol = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}'
rg_nopass_case 605 "a CloudFront declaration in a .hcl file is not judgeable" "Origin reachable without the edge" infra/stack.hcl \
'resource "aws_cloudfront_distribution" "d" {
  enabled = true
}'
rg_nopass_case 605 "a security group declaration in a shell heredoc is not judgeable" "Origin reachable without the edge" infra/gen.sh \
"cat > main.tf <<'EOF'
resource \"aws_cloudfront_distribution\" \"d\" {}
resource \"aws_security_group\" \"o\" {
  ingress {
    from_port = 443
    to_port = 443
    protocol = \"tcp\"
    cidr_blocks = [\"0.0.0.0/0\"]
  }
}
EOF"
rg_noparse_case 606 "a script that only names aws_instance in a command is not a declaration" infra/show.sh \
'terraform state show aws_instance.web'
rg_json_k="$(mktemp -d)"
printf '%s\n' '{"name":"x","version":"1.0.0","scripts":{"build":"tsc"}}' | rg_put "$rg_json_k" infra/package.json
assert "P-605 a JSON file with no selector keyword is not selected (no Parser coverage)" \
  "$(rg_has "$(run_check_output "$(rg 605)" "$rg_json_k")" WARN "Parser coverage")" "no"
assert "P-606 a JSON file with no selector keyword is not selected (no Parser coverage)" \
  "$(rg_has "$(run_check_output "$(rg 606)" "$rg_json_k")" WARN "Parser coverage")" "no"
rm -rf "$rg_json_k"

# ---------------------------------------------------------------------------
# Third review round. One line can hold several things to judge, and the check must judge every one of them, never
# only the first or the last: several forwardedHeaders mappings, nginx directives or list elements on a line; several
# nft commands in one argument; a flow mapping holding several attributes. A brace or # inside a string or a comment
# is text. What nft would reject is not the ruleset it appears to be, and a state that is still open at the end of the
# file is not a pass.
#
# Re-checked against nftables 1.1.3 (`nft -c -f`, Debian container, with CAP_NET_ADMIN) while writing these. RAN:
#   policy DROP, Drop, "drop", 'drop', 1, (empty), accept, (comma), reject, $x    syntax error
#   policy drop; policy accept;  and the reverse, in one chain body              "you cannot set chain policy twice"
#   TYPE filter ...   and   hook INPUT                                             syntax error / unknown chain hook
#   add chain ... { ... } add rule ...   (nothing between them)                    syntax error
#   add chain ... { ... }; add rule ...   and two chains separated by ;           accepted
#   type filter hook input ...; type filter hook forward ...; in one chain body    accepted (which hook wins is not stated)
# Not run: Traefik, nginx, Express, Gunicorn and CloudFormation behaviour.
# ---------------------------------------------------------------------------
# P-605: several forwardedHeaders mappings on one line.
rg_fwd_case "two inline forwardedHeaders mappings, the first insecure"          yes traefik.yml 'x: {a: {forwardedHeaders: {insecure: true}}, b: {forwardedHeaders: {insecure: false}}}'
rg_fwd_case "two inline forwardedHeaders mappings, the second insecure"         yes traefik.yml 'x: {a: {forwardedHeaders: {insecure: false}}, b: {forwardedHeaders: {insecure: true}}}'
rg_fwd_case "three inline forwardedHeaders mappings, the middle one insecure"   yes traefik.yml 'x: {a: {forwardedHeaders: {insecure: false}}, b: {forwardedHeaders: {insecure: true}}, c: {forwardedHeaders: {insecure: false}}}'
rg_fwd_case "three inline forwardedHeaders mappings, all safe"                  no  traefik.yml 'x: {a: {forwardedHeaders: {insecure: false}}, b: {forwardedHeaders: {trustedIPs: ["10.0.0.0/8"]}}, c: {forwardedHeaders: {insecure: false}}}'
rg_fwd_case "JSON: the first mapping trusts 0.0.0.0/0, the second is private"   yes traefik.json '{"a":{"forwardedHeaders":{"trustedIPs":["0.0.0.0/0"]}},"b":{"forwardedHeaders":{"trustedIPs":["10.0.0.0/8"]}}}'
rg_fwd_case "JSON: the first mapping is private, the second trusts ::/0"        yes traefik.json '{"a":{"forwardedHeaders":{"trustedIPs":["10.0.0.0/8"]}},"b":{"forwardedHeaders":{"trustedIPs":["::/0"]}}}'
rg_fwd_case "a mapping that spans lines, then a second one insecure after its closing brace" yes traefik.yml $'forwardedHeaders: {\n  insecure: false\n}, other: {forwardedHeaders: {insecure: true}}'
rg_fwd_case "a mapping that spans lines, then a second one safe after its closing brace"     no  traefik.yml $'forwardedHeaders: {\n  insecure: false\n}, other: {forwardedHeaders: {insecure: false}}'
rg_fwd_case "a second mapping that itself spans lines after the first one closes"            yes traefik.yml $'forwardedHeaders: {\n  insecure: false\n}, other: {forwardedHeaders: {\n  insecure: true\n}}'
rg_fwd_case "a comment after a closed mapping is not read"                      no  traefik.yml 'forwardedHeaders: {insecure: false} # insecure: true'
# P-605: braces, # and quotes inside a mapping that is still open.
rg_fwd_case "a } inside a double-quoted string does not close the mapping"      yes traefik.yml $'forwardedHeaders: {\n  note: "}",\n  insecure: true\n}'
rg_fwd_case "a } inside a single-quoted string does not close the mapping"      yes traefik.yml $'forwardedHeaders: {\n  note: \'}\',\n  insecure: true\n}'
rg_fwd_case "a } inside a trailing # comment does not close the mapping"        yes traefik.yml $'forwardedHeaders: {\n  trustedIPs: ["10.0.0.0/8"], # }\n  insecure: true\n}'
rg_fwd_case "a } in a comment on the opening line does not close the mapping"   yes traefik.yml $'forwardedHeaders: { # }\n  insecure: true\n}'
rg_fwd_case "a } inside a string on a one-line mapping does not close it"        yes traefik.yml 'forwardedHeaders: {note: "}", insecure: true}'
rg_fwd_case "a # inside a string is not a comment"                               yes traefik.yml $'forwardedHeaders: {\n  note: "a # b",\n  insecure: true\n}'
rg_fwd_case "nested braces do not end the mapping early"                         yes traefik.yml $'forwardedHeaders: {\n  inner: {a: 1},\n  insecure: true\n}'
rg_fwd_case "an insecure true in a comment line inside the mapping is not read"  no  traefik.yml $'forwardedHeaders: {\n  # insecure: true\n  insecure: false\n}'
rg_fwd_case "a line inside an open mapping is still judged by the other detectors" yes traefik.yml $'forwardedHeaders: {\n  insecure: false,\n  x: app.set(\'trust proxy\', true)\n}'
rg_fwd_case "a closed mapping with braces in strings and insecure false is clean"  no  traefik.yml $'forwardedHeaders: {\n  note: "}",\n  insecure: false\n}'
rg_noparse_case 605 "a closed mapping with braces in strings and insecure false"   traefik.yml $'forwardedHeaders: {\n  note: "}",\n  insecure: false\n}'
rg_nopass_case 605 "a forwardedHeaders mapping still open at the end of the file" "Forwarded client address" traefik.yml $'forwardedHeaders: {\n  insecure: false'
rg_nopass_case 605 "a string still open inside a mapping at the end of the file"  "Forwarded client address" traefik.yml $'forwardedHeaders: {\n  note: "abc,\n  insecure: false\n}'
rg_two="$(mktemp -d)"
printf '%s\n' $'forwardedHeaders: {\n  insecure: false' | rg_put "$rg_two" a/traefik.yml
printf '%s\n' $'entryPoints:\n  web:\n    address: ":80"' | rg_put "$rg_two" b/traefik.yml
rg_o="$(run_check_output "$(rg 605)" "$rg_two")"
assert "P-605 a mapping left open by the first of two files is reported as Parser coverage" "$(rg_has "$rg_o" WARN "Parser coverage")" "yes"
assert "P-605 a mapping left open by the first of two files is not carried into the second" "$(rg_has "$rg_o" WARN "Forwarded client address")" "no"
assert "P-605 a mapping left open by the first of two files gives no PASS" "$(rg_has "$rg_o" PASS "Forwarded client address")" "no"
rm -rf "$rg_two"
# P-605: nginx directives and list elements, several to a line.
rg_fwd_case "nginx: a second set_real_ip_from on the line is 0.0.0.0/0"          yes nginx.conf $'server {\n  set_real_ip_from 10.0.0.0/8; set_real_ip_from 0.0.0.0/0;\n  real_ip_header X-Forwarded-For;\n}'
rg_fwd_case "nginx: set_real_ip_from and real_ip_header on one line"             yes nginx.conf 'set_real_ip_from 0.0.0.0/0; real_ip_header X-Forwarded-For;'
rg_fwd_case "nginx: a second real_ip_header on the line names a forwarded header" yes nginx.conf $'set_real_ip_from 0.0.0.0/0;\nreal_ip_header proxy_protocol; real_ip_header X-Real-IP;'
rg_fwd_case "nginx: a whole server block on one line"                             yes nginx.conf 'server { set_real_ip_from ::/0; real_ip_header X-Forwarded-For; }'
rg_fwd_case "nginx: private ranges twice on a line are clean"                     no  nginx.conf 'set_real_ip_from 10.0.0.0/8; set_real_ip_from 172.16.0.0/12; real_ip_header X-Forwarded-For;'
rg_fwd_case "nginx: 0.0.0.0/0 with a proxy_protocol header only is inert"         no  nginx.conf 'set_real_ip_from 0.0.0.0/0; real_ip_header proxy_protocol;'
rg_fwd_case "Express trust proxy list with 0.0.0.0/0 second"                      yes src/a.js "app.set('trust proxy', ['10.0.0.0/8', '0.0.0.0/0']);"
rg_fwd_case "Express trust proxy list with ::/0 last of three"                    yes src/a.js "app.set('trust proxy', ['loopback', '10.0.0.0/8', '::/0']);"
rg_fwd_case "Express trust proxy list of private ranges is clean"                 no  src/a.js "app.set('trust proxy', ['loopback', '10.0.0.0/8', '172.16.0.0/12']);"
rg_fwd_case "a 0.0.0.0/0 after the Express list closes is not the list's"         no  src/a.js "app.set('trust proxy', ['10.0.0.0/8']); allow('0.0.0.0/0');"
rg_fwd_case "Gunicorn forwarded_allow_ips with * second in the list"              yes deploy/gunicorn.conf.py 'forwarded_allow_ips = "10.0.0.1,*"'
rg_fwd_case "Gunicorn forwarded_allow_ips with * after a comma and a space"       yes deploy/gunicorn.conf.py 'forwarded_allow_ips = "10.0.0.1, *"'
rg_fwd_case "FORWARDED_ALLOW_IPS with * last of three"                            yes .env 'FORWARDED_ALLOW_IPS=10.0.0.1,10.0.0.2,*'
rg_fwd_case "a JSON-array Dockerfile CMD with * second in the list"               yes Dockerfile 'CMD ["gunicorn", "--forwarded-allow-ips", "10.0.0.1,*", "app:app"]'
rg_fwd_case "a prefix wildcard is not *"                                          no  deploy/gunicorn.conf.py 'forwarded_allow_ips = "10.0.0.*"'
rg_fwd_case "an unrelated * later on the command line is not the list's"          no  Dockerfile 'CMD gunicorn --forwarded-allow-ips 10.0.0.1 --access-logfile * app:app'

# P-604: several nft commands in one shell argument or line, and what follows a chain body.
RG_BODY_IN='type filter hook input priority 0; policy drop;'
RG_BODY_FW='type filter hook forward priority 0; policy drop;'
rg_nft_case "chain then rule in one quoted argument: the rule is judged"          "P-604 Unconditional accept," fw.sh "nft 'add chain inet filter input { $RG_BODY_IN }; add rule inet filter input accept'"
rg_nft_case "rule then chain in one quoted argument: the rule is judged"          "P-604 Unconditional accept," fw.sh "nft 'add rule inet filter input accept; add chain inet filter input { $RG_BODY_IN }'"
rg_nft_case "chain then a policy change in one quoted argument"                   "P-604 Base chain default policy," fw.sh "nft 'add chain inet filter input { $RG_BODY_IN }; chain inet filter input { policy accept; }'"
rg_nft_case "two chains in one quoted argument, the second accepts"               "P-604 Base chain default policy," fw.sh "nft 'add chain inet filter input { $RG_BODY_IN }; add chain inet filter forward { type filter hook forward priority 0; policy accept; }'"
rg_nft_case "two chains in one quoted argument, both drop: clean"                 "" fw.sh "nft 'add chain inet filter input { $RG_BODY_IN }; add chain inet filter forward { $RG_BODY_FW }'"
rg_nft_case "a table, two chains and a matching rule in one argument: clean"      "" fw.sh "nft 'add table inet filter; add chain inet filter input { $RG_BODY_IN }; add rule inet filter input ct state established accept'"
rg_nft_case "a double-quoted argument holding a chain and a bare accept rule"      "P-604 Unconditional accept," fw.sh "nft \"add chain inet filter input { $RG_BODY_IN }; add rule inet filter input accept\""
rg_nft_case "a here-string holding a chain and a bare accept rule"                 "P-604 Unconditional accept," fw.sh "nft -f - <<< 'add chain inet filter input { $RG_BODY_IN }; add rule inet filter input accept'"
rg_nft_case "an echo piped to nft holding a chain and a bare accept rule"          "P-604 Unconditional accept," fw.sh "echo 'add chain inet filter input { $RG_BODY_IN }; add rule inet filter input accept' | nft -f -"
rg_nft_case "a flush after a rule in one quoted argument leaves the ruleset not judgeable"  "P-604 Ruleset not judgeable," fw.sh "table inet f { chain input { type filter hook input priority 0; policy drop; } }
nft 'add rule inet f input ct state established accept; flush ruleset'"
rg_nft_case "a ; inside an nft string is not a separator"                         "" fw.sh "nft 'add chain inet filter input { $RG_BODY_IN }; add rule inet filter input tcp dport 22 accept comment \"x; accept\"'"
rg_nft_case "a backslash-escaped body and a second command"                       "P-604 Unconditional accept," fw.sh "nft add chain inet filter input \{ type filter hook input priority 0\; policy drop\; \}\; add rule inet filter input accept"
rg_nochain_case "command text after a chain body with nothing between them (nft rejects it)" fw.sh "nft 'add chain inet filter input { $RG_BODY_IN } add rule inet filter input accept'"
rg_nochain_case "a chain body that continues on the next line, holding a later policy" fw.sh $'add chain inet filter input { type filter hook input priority 0; policy drop;\npolicy accept; }'
rg_pad4="$(printf 'x%.0s' $(seq 1 4200))"
rg_nochain_case "a command line over the length cap holding a chain and a bare accept rule" cap.sh "nft add chain inet filter input '{ $RG_BODY_IN }'; echo $rg_pad4; nft add rule inet filter input accept"
rg_els="$(printf '10.0.%d.1, ' $(seq 1 500))"
rg_nft_case "a block-form ruleset on one line over the length cap is still read"   "" big.nft "table inet f { chain input { type filter hook input priority filter; policy drop; } set s { type ipv4_addr; elements = { ${rg_els}1.1.1.1 } } }"
rg_nft_case "the same line with policy accept is still flagged"                    "P-604 Base chain default policy," big.nft "table inet f { chain input { type filter hook input priority filter; policy accept; } set s { type ipv4_addr; elements = { ${rg_els}1.1.1.1 } } }"

# P-604: a policy or hook that nft does not read as written, and one stated twice.
for rg_pv in 'DROP' 'Drop' '"drop"' '1' '' 'accept,' 'reject' '$p' 'drop foo' 'accept'; do
  rg_nft_case "block form: policy ${rg_pv:-(empty)} is not a policy drop" "P-604 Base chain default policy," v.nft "table inet f {
  chain input { type filter hook input priority 0; policy $rg_pv; }
}"
done
for rg_pv in 'DROP' 'Drop' '"drop"' '1' '' 'accept,' 'reject' '$p' 'drop foo' 'accept'; do
  rg_nft_case "a later command with policy ${rg_pv:-(empty)} does not leave the earlier drop in force" "P-604 Base chain default policy," v.sh "nft add chain inet filter input '{ $RG_BODY_IN }'
nft chain inet filter input '{ policy $rg_pv; }'"
done
rg_nft_case "a policy \"drop\" quoted for nft inside shell single quotes is not a drop"  "P-604 Base chain default policy," v.sh "nft add chain inet filter input '{ type filter hook input priority 0; policy \"drop\"; }'"
rg_nft_case "a policy \\\"drop\\\" quoted for nft inside shell double quotes is not a drop" "P-604 Base chain default policy," v.sh "nft add chain inet filter input \"{ type filter hook input priority 0; policy \\\"drop\\\"; }\""
rg_nft_case "block form: policy drop then policy accept in one chain"             "P-604 Base chain default policy," v.nft $'table inet f {\n  chain input { type filter hook input priority 0; policy drop; policy accept; }\n}'
rg_nft_case "block form: policy accept then policy drop in one chain (nft rejects it)" "P-604 Base chain default policy," v.nft $'table inet f {\n  chain input { type filter hook input priority 0; policy accept; policy drop; }\n}'
rg_nft_case "command form: policy drop then policy accept in one body"             "P-604 Base chain default policy," v.sh "nft add chain inet filter input '{ type filter hook input priority 0; policy drop; policy accept; }'"
rg_nft_case "command form: policy accept then policy drop in one body (nft rejects it)" "P-604 Base chain default policy," v.sh "nft add chain inet filter input '{ type filter hook input priority 0; policy accept; policy drop; }'"
rg_nft_case "block form: lower-case policy drop and a comment is clean"           "" v.nft $'table inet f {\n  chain input { type filter hook input priority 0; policy drop; } # policy accept\n}'
rg_nochain_case "hook INPUT in upper case (nft: unknown chain hook)"               v.nft $'table inet f {\n  chain input { type filter hook INPUT priority 0; policy drop; }\n}'
rg_nochain_case "TYPE in upper case (nft: syntax error)"                           v.nft $'table inet f {\n  chain input { TYPE filter hook input priority 0; policy drop; }\n}'
rg_nochain_case "POLICY in upper case is not read as a policy statement"           v.nft $'table inet f {\n  chain input { type filter hook input priority 0; POLICY drop; }\n}'
rg_nochain_case "two type statements in one chain body (which hook wins is not stated)" v.nft $'table inet f {\n  chain input { type filter hook input priority 0; type filter hook forward priority 0; policy drop; }\n}'
rg_nochain_case "command form: hook INPUT in upper case"                           v.sh "nft add chain inet filter input '{ type filter hook INPUT priority 0; policy drop; }'"
rg_nochain_case "command form: two type statements in one body"                    v.sh "nft add chain inet filter input '{ type filter hook input priority 0; type filter hook forward priority 0; policy drop; }'"

# P-606: a flow mapping holds several attributes on one line.
rg_cfn_imds() {   # <description> <expected locations> <MetadataOptions lines, indented by 8 spaces>
  rg_imds_case "$1" "$2" infra/t.yaml "Resources:
  I:
    Type: AWS::EC2::Instance
    Properties:
      ImageId: ami-1
      MetadataOptions:
$3"
}
rg_cfn_imds "CloudFormation flow mapping: tokens optional, hop limit 1"            "infra/t.yaml:7 " '        {HttpTokens: optional, HttpPutResponseHopLimit: 1}'
rg_cfn_imds "CloudFormation flow mapping: tokens required, hop limit 5"            "infra/t.yaml:7 " '        {HttpTokens: required, HttpPutResponseHopLimit: 5}'
rg_cfn_imds "CloudFormation flow mapping: tokens optional, hop limit 5"            "infra/t.yaml:7 " '        {HttpTokens: optional, HttpPutResponseHopLimit: 5}'
rg_cfn_imds "CloudFormation flow mapping: hop limit first, then optional tokens"   "infra/t.yaml:7 " '        {HttpPutResponseHopLimit: 1, HttpTokens: optional}'
rg_cfn_imds "CloudFormation flow mapping: quoted keys and values, tokens optional" "infra/t.yaml:7 " '        {"HttpTokens": "optional", "HttpEndpoint": "enabled"}'
rg_cfn_imds "CloudFormation flow mapping: tokens required, hop limit 1 is clean"   none             '        {HttpTokens: required, HttpPutResponseHopLimit: 1}'
rg_cfn_imds "CloudFormation flow mapping: tokens required alone is clean"          none             '        {HttpTokens: required}'
rg_cfn_imds "CloudFormation flow mapping: a disabled endpoint is clean"            none             '        {HttpEndpoint: disabled, HttpTokens: optional}'
rg_cfn_imds "CloudFormation flow mapping: a trailing comment after the closing brace is cut" none  '        {HttpTokens: required, HttpPutResponseHopLimit: 1} # optional'
rg_cfn_inline() {   # <description> <expected locations> <the mapping, written on the MetadataOptions line>
  rg_imds_case "$1" "$2" infra/t.yaml "Resources:
  I:
    Type: AWS::EC2::Instance
    Properties:
      ImageId: ami-1
      MetadataOptions: $3"
}
rg_cfn_inline "CloudFormation: the mapping on the key's own line, tokens optional"        "infra/t.yaml:6 " '{HttpTokens: optional, HttpPutResponseHopLimit: 1}'
rg_cfn_inline "CloudFormation: the mapping on the key's own line, hop limit 5"            "infra/t.yaml:6 " '{HttpTokens: required, HttpPutResponseHopLimit: 5}'
rg_cfn_inline "CloudFormation: the mapping on the key's own line, required and 1 is clean" none            '{HttpTokens: required, HttpPutResponseHopLimit: 1}'
rg_imds_case "CloudFormation: a mapping that spans lines, trailing commas, tokens optional" "infra/t.yaml:7 " infra/t.yaml 'Resources:
  I:
    Type: AWS::EC2::Instance
    Properties:
      ImageId: ami-1
      MetadataOptions: {
        HttpTokens: optional,
        HttpPutResponseHopLimit: 1
      }'
rg_imds_case "CloudFormation: a mapping that spans lines, trailing commas, hop limit 4" "infra/t.yaml:8 " infra/t.yaml 'Resources:
  I:
    Type: AWS::EC2::Instance
    Properties:
      ImageId: ami-1
      MetadataOptions: {
        HttpTokens: required,
        HttpPutResponseHopLimit: 4
      }'
rg_imds_case "CloudFormation: a mapping that spans lines, required and 1 is clean" none infra/t.yaml 'Resources:
  I:
    Type: AWS::EC2::Instance
    Properties:
      ImageId: ami-1
      MetadataOptions: {
        HttpTokens: required,
        HttpPutResponseHopLimit: 1
      }'

# ---------------------------------------------------------------------------
# Fourth review round. A setting is never read from a comment, and a value is cut where its language cuts it. The
# checks read a line after cutting a comment off it, outside quotes: # and // anywhere in HCL, # at the start of a
# word and // after whitespace elsewhere, /* */ in HCL, where a block can run across lines. Every case below is
# written with the judgeable token first, second and last, quoted and bare, with and without a trailing comment.
#
# RAN against nftables 1.1.3 (`nft -c -f`, Debian container, CAP_NET_ADMIN) while writing the P-604 cases; see the
# blocks that use them. Not run: Terraform, CloudFormation, Traefik, nginx, Express, Gunicorn.
# ---------------------------------------------------------------------------
# P-606: a comment cannot supply a metadata fact (http_endpoint disabled turns the whole resource clean), and a
# comment cannot take one away.
rg_tf_mo() {   # <attribute lines for metadata_options>   -> a one-resource Terraform file, attributes from line 3
  printf 'resource "aws_instance" "a" {\n  metadata_options {\n%s\n  }\n}' "$1"
}
rg_cm_forms=('# %s' '// %s' '/* %s */')
for rg_form in "${rg_cm_forms[@]}"; do
  rg_cm_off="$(printf "$rg_form" 'http_endpoint = "disabled"')"
  rg_cm_hop="$(printf "$rg_form" 'http_put_response_hop_limit = 5')"
  rg_cm_opt="$(printf "$rg_form" 'http_tokens = "optional"')"
  rg_imds_case "comment form [$rg_form]: optional tokens with a commented 'endpoint disabled' is still reported" "infra/a.tf:3 " infra/a.tf \
    "$(rg_tf_mo "    http_tokens = \"optional\" $rg_cm_off")"
  rg_imds_case "comment form [$rg_form]: required tokens with a commented hop limit of 5 is clean" none infra/a.tf \
    "$(rg_tf_mo "    http_tokens = \"required\" $rg_cm_hop")"
  rg_imds_case "comment form [$rg_form]: required tokens with a commented 'optional' is clean" none infra/a.tf \
    "$(rg_tf_mo "    http_tokens = \"required\" $rg_cm_opt")"
  rg_imds_case "comment form [$rg_form]: a real hop limit of 3 with a commented 1 is reported at the hop line" "infra/a.tf:4 " infra/a.tf \
    "$(rg_tf_mo "    http_tokens = \"required\"
    http_put_response_hop_limit = 3 $(printf "$rg_form" 'http_put_response_hop_limit = 1')")"
  # A line comment that comes first swallows the rest of the line, so tokens are left out of the block (reported at the
  # metadata_options line); only a block comment leaves the attribute after it live.
  if [[ "$rg_form" == '/*'* ]]; then rg_first_want="infra/a.tf:3 "; else rg_first_want="infra/a.tf:2 "; fi
  rg_imds_case "comment form [$rg_form]: a comment first on the line hides only what is inside the comment" "$rg_first_want" infra/a.tf \
    "$(rg_tf_mo "    $rg_cm_off http_tokens = \"optional\"")"
done
rg_imds_case "a trailing space after optional does not hide it" "infra/a.tf:3 " infra/a.tf "$(rg_tf_mo '    http_tokens = "optional"  ')"
rg_imds_case "a trailing tab after optional does not hide it"   "infra/a.tf:3 " infra/a.tf "$(rg_tf_mo $'    http_tokens = "optional"\t')"
rg_imds_case "a trailing space after a hop limit of 2 does not hide it" "infra/a.tf:4 " infra/a.tf \
  "$(rg_tf_mo $'    http_tokens = "required"\n    http_put_response_hop_limit = 2  ')"
rg_imds_case "a # inside a string is text, not a comment" "infra/a.tf:4 " infra/a.tf \
  "$(rg_tf_mo $'    note = "a # b"\n    http_tokens = "optional"')"
rg_imds_case "a // inside a string is text, not a comment" "infra/a.tf:4 " infra/a.tf \
  "$(rg_tf_mo $'    note = "http://x"\n    http_tokens = "optional"')"
rg_imds_case "a block comment that holds a whole metadata_options block does not count as one" "infra/a.tf:1 " infra/a.tf $'resource "aws_instance" "a" {\n  /*\n  metadata_options {\n    http_tokens = "required"\n  }\n  */\n}'
rg_imds_case "a block comment that holds a whole unhardened resource is not a resource" none infra/a.tf $'/*\nresource "aws_instance" "old" {\n  ami = "x"\n}\n*/\nresource "aws_instance" "a" {\n  metadata_options {\n    http_tokens = "required"\n  }\n}'
rg_imds_case "text after a block comment closes on the same line is read" "infra/a.tf:3 " infra/a.tf \
  "$(rg_tf_mo '    /* start */ http_tokens = "optional" /* end */')"
rg_nopass_case 606 "a block comment still open at the end of the file" "Instance metadata service" infra/a.tf $'resource "aws_instance" "a" {\n  metadata_options {\n    http_tokens = "required"\n  }\n}\n/* never closed'
rg_nopass_case 606 "a block comment left open by one file is reported and not carried into the next" "Instance metadata service" infra/a.tf $'resource "aws_instance" "a" {\n}\n/* never closed'
# P-606 CloudFormation: a # comment after whitespace.
rg_cfn_mo() {   # <MetadataOptions content lines, indented by 8>
  printf 'Resources:\n  A:\n    Type: AWS::EC2::Instance\n    Properties:\n      MetadataOptions:\n%s' "$1"
}
rg_imds_case "cfn: optional tokens with a commented 'HttpEndpoint: disabled' is reported" "infra/t.yaml:6 " infra/t.yaml \
  "$(rg_cfn_mo '        HttpTokens: optional # HttpEndpoint: disabled')"
rg_imds_case "cfn: required tokens with a commented hop limit is clean" none infra/t.yaml \
  "$(rg_cfn_mo '        HttpTokens: required # HttpPutResponseHopLimit: 5')"
rg_imds_case "cfn: required tokens with a commented 'optional' is clean" none infra/t.yaml \
  "$(rg_cfn_mo '        HttpTokens: required # HttpTokens: optional')"
rg_imds_case "cfn: a trailing space after optional does not hide it" "infra/t.yaml:6 " infra/t.yaml "$(rg_cfn_mo '        HttpTokens: optional  ')"
rg_imds_case "cfn: a # inside a quoted value is text" "infra/t.yaml:6 " infra/t.yaml \
  "$(rg_cfn_mo '        HttpTokens: "optional" # c')"
rg_imds_case "cfn: an inline mapping with a # inside a string reads the setting after it" "infra/t.yaml:5 " infra/t.yaml \
  "$(rg_cfn_mo '' | sed '$d')
      MetadataOptions: {HttpEndpoint: enabled, Note: \"a # b\", HttpTokens: optional}"
rg_imds_case "cfn: an apostrophe in a description is not a quote (the comment after it is cut)" none infra/t.yaml \
  $'Resources:\n  A:\n    Type: AWS::EC2::Instance\n    Properties:\n      Tags: it\'s fine # HttpTokens: optional\n      MetadataOptions:\n        HttpTokens: required'
rg_imds_case "cfn: a Type line with a trailing comment is a resource and is judged" "infra/t.yaml:3 " infra/t.yaml \
  $'Resources:\n  A:\n    Type: AWS::EC2::Instance # web\n    Properties:\n      ImageId: ami-1'
rg_imds_case "cfn: MetadataOptions with a trailing comment still owns the lines below it" none infra/t.yaml \
  "$(rg_cfn_mo '        HttpTokens: required' | sed 's/MetadataOptions:/MetadataOptions: # hardened/')"
rg_noparse_case 606 "a comment-only and blank-line-heavy template" infra/t.yaml $'# header\n\nResources:\n  A:\n    Type: AWS::EC2::Instance # web\n    Properties:\n      MetadataOptions:\n        # tokens\n        HttpTokens: required # ok\n'
# P-604 (nftables 1.1.3, `nft -c -f`, RAN): a `{` that ends a line leaves the body open on the following lines, and nft
# accepts that. The lines after it are not read as the body, so whatever the body holds (a policy, a type, a rule) is
# unseen and the file is not judgeable, whether or not the open line names a hook.
rg_nopass_case 604 "an add chain whose body opens at the end of the line (multi-line policy-only change after a drop chain)" "nftables base chains" fw/a.nft \
  $'add table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }\nadd chain inet filter input {\n  policy accept;\n}'
rg_nopass_case 604 "a chain command (no add) whose body opens at the end of the line" "nftables base chains" fw/a.nft \
  $'add table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }\nchain inet filter input {\n  policy accept;\n}'
rg_nopass_case 604 "a multi-line chain command inside a here-document handed to nft" "nftables base chains" fw/a.sh \
  $'nft -f - <<EOF\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }\nchain inet filter input {\n  policy accept;\n}\nEOF'
rg_nopass_case 604 "a multi-line chain command inside a shell-quoted argument" "nftables base chains" fw/a.sh \
  $'nft add chain inet filter input \'{ type filter hook input priority 0; policy drop; }\'\nnft \'chain inet filter input {\n  policy accept; }\''
rg_nopass_case 604 "an add chain whose body opens at the end of the line, holding the type and a drop policy" "nftables base chains" fw/a.nft \
  $'add table inet filter\nadd chain inet filter input {\n  type filter hook input priority 0; policy drop;\n}'
rg_nochain_case "an open body whose first line is only the brace" fw/a.nft $'add table inet filter\nadd chain inet filter input {\n  type filter hook input priority 0; policy accept;\n}'
rg_nft_case "a chain command closed on its own line is read as before"  "" fw/a.nft $'add table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }'
rg_nft_case "a closed policy-only change to accept after a drop chain is flagged" "P-604 Base chain default policy," fw/a.nft \
  $'add table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }\nchain inet filter input { policy accept; }'

# P-604: every statement of a command-form chain body is judged. nft accepts a rule in the body, a rule before the type
# and a bare accept; the block form already flagged the last one.
for rg_acc in 'accept' 'counter accept' 'log accept' 'meta mark set 1 accept' 'counter log prefix "x" accept' 'accept comment "all"'; do
  rg_nft_case "command form: a body holding the rule [$rg_acc] after the policy is an unconditional accept" "P-604 Unconditional accept," fw.sh \
    "nft 'add chain inet f input { type filter hook input priority 0; policy drop; $rg_acc; }'"
  rg_nft_case "nft file: a body holding the rule [$rg_acc] after the policy is an unconditional accept" "P-604 Unconditional accept," fw.nft \
    $'add table inet f\nadd chain inet f input { type filter hook input priority 0; policy drop; '"$rg_acc"$'; }'
done
rg_nft_case "command form: a bare accept before the type statement still counts" "P-604 Unconditional accept," fw.sh \
  "nft 'add chain inet f input { accept; type filter hook input priority 0; policy drop; }'"
rg_nft_case "command form: a bare accept in a forward chain counts" "P-604 Unconditional accept," fw.sh \
  "nft 'add chain inet f forward { type filter hook forward priority 0; policy drop; accept; }'"
rg_nft_case "command form: a bare accept in the middle of three rules counts" "P-604 Unconditional accept," fw.sh \
  "nft 'add chain inet f input { type filter hook input priority 0; policy drop; ct state invalid drop; accept; tcp dport 22 accept; }'"
rg_nft_case "command form: conditional accepts are clean" "" fw.sh \
  "nft 'add chain inet f input { type filter hook input priority 0; policy drop; ct state established,related accept; iif \"lo\" accept; tcp dport 22 accept; }'"
rg_nft_case "command form: a counter alone is not an accept" "" fw.sh \
  "nft 'add chain inet f input { type filter hook input priority 0; policy drop; counter; }'"
rg_nft_case "command form: an accept in a chain that hooks nothing is not judged" "" fw.sh \
  "nft 'add chain inet f input { type filter hook input priority 0; policy drop; }; add chain inet f mine { accept; }'"
rg_nft_case "command form: an accept after a set with braces is conditional" "" fw.sh \
  "nft 'add chain inet f input { type filter hook input priority 0; policy drop; ip saddr { 10.0.0.1, 10.0.0.2 } accept; }'"
rg_nft_case "command form: an accept in a body whose policy accept is also reported" "P-604 Base chain default policy,P-604 Unconditional accept," fw.sh \
  "nft 'add chain inet f input { type filter hook input priority 0; policy accept; accept; }'"

# P-604 (RAN): nft reads quotes as its own syntax in a script, and a here-document handed to nft is a script; only a
# shell removes them. The text is passed on as written there, so policy "drop" is the string "drop", which nft refuses.
for rg_nf in fw.nft fw.nftables nftables.conf fw.rules; do
  rg_nft_case "nft script [$rg_nf]: policy \"drop\" in an add chain is not a drop (nft refuses a string)" "P-604 Base chain default policy," "$rg_nf" \
    $'add table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy "drop"; }'
  rg_nft_case "nft script [$rg_nf]: policy drop in an add chain is clean" "" "$rg_nf" \
    $'add table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }'
done
rg_nft_case "a here-document holding policy \"drop\" is not a drop" "P-604 Base chain default policy," fw.sh \
  $'nft -f - <<EOF\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy "drop"; }\nEOF'
rg_nft_case "a quoted here-document word holding policy \"drop\" is not a drop" "P-604 Base chain default policy," fw.sh \
  $'nft -f - <<\'EOF\'\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy "drop"; }\nEOF'
rg_nft_case "a <<- here-document with a tab-indented end word holding policy \"drop\"" "P-604 Base chain default policy," fw.sh \
  $'nft -f - <<-EOF\n\tadd table inet filter\n\tadd chain inet filter input { type filter hook input priority 0; policy "drop"; }\n\tEOF'
# Review round 6: every spelling of "nft reads this here-document" makes its body nft text (quotes are nft syntax, so
# policy "drop" is not a drop), and a here-document for any other consumer that holds a quoted chain statement cannot be
# judged either way.
rg_hd_forms=('nft --file - <<EOF' 'nft -nf - <<EOF' 'nft -f /dev/fd/0 <<EOF' 'nft -f /proc/self/fd/0 <<EOF'
  'cat > /etc/nftables.conf <<EOF' 'cat >/etc/nftables.conf <<EOF' 'tee /etc/nftables.d/x.nft <<EOF' 'tee -a /etc/nftables.d/x.rules <<EOF')
for rg_op in "${rg_hd_forms[@]}"; do
  rg_nft_case "here-document opened by [$rg_op] holding policy \"drop\" is not a drop" "P-604 Base chain default policy," fw.sh \
    "$rg_op"$'\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy "drop"; }\nEOF'
  rg_nft_case "here-document opened by [$rg_op] holding a plain drop policy is clean" "" fw.sh \
    "$rg_op"$'\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }\nEOF'
done
rg_nft_case "a here-document for another consumer holding a quoted chain statement is not judgeable" "P-604 Parser coverage," fw.sh \
  $'cat <<EOF\nadd chain inet filter input { type filter hook input priority 0; policy "drop"; }\nEOF'
rg_cmd_case "a # line that closes a multi-line XML comment does not hide an ACCEPT zone" yes firewalld/zones/open.xml \
  $'<!--\n a note\n# -->\n<zone target="ACCEPT"></zone>'
rg_cmd_case "a zone inside an XML comment whose lines start with # is still commented out" no firewalld/zones/open.xml \
  $'<!--\n# <zone target="ACCEPT"></zone>\n-->'
# Review round 7: a here-document word that is not quoted is expanded by the shell before nft reads it, so the expansion
# guard applies even when nft is the consumer; and only the command that owns the << decides who reads the body.
rg_nft_case "an unquoted here-document for nft holding \${VAR#x} in a chain statement is not judgeable" "P-604 Parser coverage," fw.sh \
  $'nft -f - <<EOF\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy ${P#x}; }\nEOF'
rg_nft_case "an unquoted here-document for nft whose policy is a variable is flagged as an invalid policy and not judgeable" "P-604 Base chain default policy,P-604 Parser coverage," fw.sh \
  $'nft -f - <<EOF\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy $POLICY; }\nEOF'
rg_nft_case "a quoted here-document word for nft with a plain drop policy is still clean" "" fw.sh \
  $'nft -f - <<\'EOF\'\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }\nEOF'
rg_nft_case "an nft file target named in a LATER command does not make this here-document nft text" "P-604 Parser coverage," fw.sh \
  $'cat <<EOF; echo done > /tmp/x.rules\nadd chain inet filter input { type filter hook input priority 0; policy "drop"; }\nEOF'
rg_nft_case "bash writing a here-document into a .nft file is not a plain writer: not nft text, not judgeable" "P-604 Parser coverage," fw.sh \
  $'bash <<EOF > /tmp/x.nft\nadd chain inet filter input { type filter hook input priority 0; policy "drop"; }\nEOF'
rg_nft_case "sudo tee into nftables.conf is a plain writer: nft text, policy \"drop\" is flagged" "P-604 Base chain default policy," fw.sh \
  $'sudo tee /etc/nftables.conf <<EOF\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy "drop"; }\nEOF'
rg_nft_case "a shell line after a here-document is a shell line again (quotes removed, so a drop)" "" fw.sh \
  $'cat <<EOF >/dev/null\nnote\nEOF\nnft add chain inet filter input \'{ type filter hook input priority 0; policy drop; }\''
rg_nft_case "a here-string is not a here-document: the shell removes its quotes (a drop)" "" fw.sh \
  "nft -f - <<< 'add chain inet filter input { type filter hook input priority 0; policy drop; }'"
rg_nft_case "a shell argument keeps its meaning: single-quoted body with policy drop is clean" "" fw.sh \
  "nft add chain inet filter input '{ type filter hook input priority 0; policy drop; }'"
rg_nft_case "a shell argument keeps its meaning: policy \"drop\" inside shell single quotes is not a drop" "P-604 Base chain default policy," fw.sh \
  "nft add chain inet filter input '{ type filter hook input priority 0; policy \"drop\"; }'"
rg_nft_case "a script with an nft shebang is an nft script: policy \"drop\" is not a drop" "P-604 Base chain default policy," fw.conf \
  $'#!/usr/sbin/nft -f\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy "drop"; }'
rg_nft_case "a script with an nft shebang and policy drop is clean" "" fw.conf \
  $'#!/usr/sbin/nft -f\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }'

# P-604 (RAN): a # outside a string starts a comment wherever it stands, mid-word included: `accept#c` is a bare accept.
rg_nft_case "nft script: accept#c (a comment glued to the verdict) is a bare accept" "P-604 Unconditional accept," fw.nft \
  $'add table inet f\nadd chain inet f input { type filter hook input priority 0; policy drop; }\nadd rule inet f input accept#c'
rg_nft_case "nft script: accept # c is a bare accept" "P-604 Unconditional accept," fw.nft \
  $'add table inet f\nadd chain inet f input { type filter hook input priority 0; policy drop; }\nadd rule inet f input accept # c'
rg_nft_case "shell argument: accept#c inside single quotes reaches nft as a bare accept" "P-604 Unconditional accept," fw.sh \
  "nft add chain inet f input '{ type filter hook input priority 0; policy drop; }'
nft 'add rule inet f input accept#c'"
rg_nft_case "nft script: a body closed on its line with a comment glued after the semicolon is a drop" "" fw.nft \
  $'add table inet f\nadd chain inet f input { type filter hook input priority 0; policy drop; }#c'
rg_nopass_case 604 "nft script: policy drop;#c hides the closing brace, so the body continues on the next line" "nftables base chains" fw.nft \
  $'add table inet f\nadd chain inet f input { type filter hook input priority 0; policy drop;#c\n}'
rg_nft_case "nft script: a # inside a string is text (the accept after it is read)" "P-604 Unconditional accept," fw.nft \
  $'add table inet f\nadd chain inet f input { type filter hook input priority 0; policy drop; }\nadd rule inet f input comment "a#b" accept'
# P-605: forwarded-allow-ips. A quoted value runs to its closing quote, where whitespace belongs to an element; a bare
# value is a shell word or an environment-file value, so a wildcard element directly after a comma and then more text is
# still a wildcard element. The wildcard is tried first, second, in the middle and last, every key style, both quote
# kinds, and with a trailing comment.
rg_fai() {   # <style: env|py|cli|clieq> <quote: none|dq|sq> <value> <yes|no>
  local style="$1" q="$2" v="$3" want="$4" val file line
  case "$q" in none) val="$v" ;; dq) val="\"$v\"" ;; sq) val="'$v'" ;; esac
  case "$style" in
    env)   file=.env;                      line="FORWARDED_ALLOW_IPS=$val" ;;
    py)    file=deploy/gunicorn.conf.py;   line="forwarded_allow_ips = $val" ;;
    cli)   file=Dockerfile;                line="CMD gunicorn --forwarded-allow-ips $val app:app" ;;
    clieq) file=Dockerfile;                line="CMD gunicorn --forwarded-allow-ips=$val app:app" ;;
  esac
  rg_fwd_case "forwarded-allow-ips [$style, $q] $v" "$want" "$file" "$line"
}
for rg_st in env cli clieq; do
  for rg_pair in '*|yes' '*,10.0.0.1|yes' '10.0.0.1,*,10.0.0.2|yes' '10.0.0.1,*|yes' '10.0.0.1,* extra|yes' '10.0.0.*|no' '10.0.0.1,10.0.0.2|no'; do
    rg_fai "$rg_st" none "${rg_pair%|*}" "${rg_pair#*|}"
  done
done
for rg_st in env py cli; do
  for rg_q in dq sq; do
    for rg_pair in '*|yes' '*,10.0.0.1|yes' '10.0.0.1, *|yes' '10.0.0.1,*,10.0.0.2|yes' '10.0.0.1,*|yes' '10.0.0.1,* extra|no' '10.0.0.*|no'; do
      [[ "$rg_st" == py && "$rg_q" == sq ]] && continue
      rg_fai "$rg_st" "$rg_q" "${rg_pair%|*}" "${rg_pair#*|}"
    done
  done
done
rg_fwd_case "forwarded-allow-ips: a bare wildcard with a trailing comment is read"            yes .env 'FORWARDED_ALLOW_IPS=10.0.0.1,*  # trust all'
rg_fwd_case "forwarded-allow-ips: a wildcard that appears only in the trailing comment is not read" no .env 'FORWARDED_ALLOW_IPS=10.0.0.1  # was ,*'
rg_fwd_case "forwarded-allow-ips: two occurrences on a line, the first safe and the second a wildcard + word" yes Dockerfile 'CMD gunicorn --forwarded-allow-ips 10.0.0.1 --forwarded-allow-ips 10.0.0.2,* app:app'
rg_fwd_case "forwarded-allow-ips: two occurrences on a line, the first a wildcard + word and the second safe" yes Dockerfile 'CMD gunicorn --forwarded-allow-ips 10.0.0.1,* a --forwarded-allow-ips 10.0.0.2 app:app'
rg_fwd_case "forwarded-allow-ips: two safe occurrences on a line are clean"                    no  Dockerfile 'CMD gunicorn --forwarded-allow-ips 10.0.0.1 --forwarded-allow-ips 10.0.0.2 app:app'
rg_fwd_case "forwarded-allow-ips: a * after an unrelated flag is not the list's"               no  Dockerfile 'CMD gunicorn --forwarded-allow-ips 10.0.0.1,10.0.0.2 --access-logfile * app:app'

# P-605: trust proxy. The value is an array (which can run over several lines), one string holding a comma-separated
# list, a bare token, or items on the lines after the key. 0.0.0.0/0 or ::/0 anywhere in the list trusts every peer.
rg_tp() {   # <description> <yes|no> <content>   (a JavaScript file)
  rg_fwd_case "trust proxy: $1" "$2" src/app.js "$3"
}
for rg_pair in \
  "'0.0.0.0/0'|yes" "'10.0.0.0/8, 0.0.0.0/0'|yes" "'0.0.0.0/0, 10.0.0.0/8'|yes" "'10.0.0.0/8, ::/0, 172.16.0.0/12'|yes" \
  "'10.0.0.0/8,172.16.0.0/12'|no" "\"::/0\"|yes" "\"10.0.0.0/8, ::/0\"|yes" "'loopback, ::/0'|yes" "'loopback, linklocal, uniquelocal'|no" \
  "['10.0.0.0/8', '0.0.0.0/0']|yes" "['0.0.0.0/0', '10.0.0.0/8']|yes" "['10.0.0.0/8', '172.16.0.0/12']|no" "1|no" "'loopback'|no"; do
  rg_tp "app.set string/array value ${rg_pair%|*}" "${rg_pair#*|}" "app.set('trust proxy', ${rg_pair%|*});"
done
rg_tp "a wildcard after the string closes is not the list's"                                     no  "app.set('trust proxy', '10.0.0.0/8'); allow('0.0.0.0/0');"
rg_tp "a wildcard in a trailing // comment is not read"                                          no  "app.set('trust proxy', '10.0.0.0/8'); // was 0.0.0.0/0"
rg_tp "a wildcard before a trailing // comment is read"                                          yes "app.set('trust proxy', '10.0.0.0/8, 0.0.0.0/0'); // all"
rg_tp "two settings on a line, the first safe and the second a wildcard string"                  yes "app.set('trust proxy', 1); app.set('trust proxy', '0.0.0.0/0');"
rg_tp "two settings on a line, the first a wildcard string and the second safe"                  yes "app.set('trust proxy', '10.0.0.0/8, ::/0'); app.set('trust proxy', 1);"
rg_tp "two safe settings on a line"                                                              no  "app.set('trust proxy', 1); app.set('trust proxy', 'loopback');"
rg_tp "an array that opens on the key line, the wildcard alone on a later line (last)"           yes $'app.set(\'trust proxy\', [\n  \'10.0.0.0/8\',\n  \'0.0.0.0/0\'\n]);'
rg_tp "an array that opens on the key line, the wildcard alone on a later line (first)"          yes $'app.set(\'trust proxy\', [\n  \'0.0.0.0/0\',\n  \'10.0.0.0/8\'\n]);'
rg_tp "an array that opens on the key line, the wildcard alone on a later line (middle)"         yes $'app.set(\'trust proxy\', [\n  \'10.0.0.0/8\',\n  \'::/0\',\n  \'172.16.0.0/12\'\n]);'
rg_tp "an array over several lines holding only private ranges"                                  no  $'app.set(\'trust proxy\', [\n  \'10.0.0.0/8\',\n  \'172.16.0.0/12\'\n]);'
rg_tp "an array whose wildcard is in a comment line inside it"                                   no  $'app.set(\'trust proxy\', [\n  \'10.0.0.0/8\',\n  // \'0.0.0.0/0\',\n  \'172.16.0.0/12\'\n]);'
rg_tp "an array whose wildcard is in a trailing comment inside it"                               no  $'app.set(\'trust proxy\', [\n  \'10.0.0.0/8\', // 0.0.0.0/0\n  \'172.16.0.0/12\'\n]);'
rg_tp "a wildcard after a multi-line array closes is not the list's"                             no  $'app.set(\'trust proxy\', [\n  \'10.0.0.0/8\'\n]); allow(\'0.0.0.0/0\');'
rg_tp "the value on the line after the key (string)"                                             yes $'app.set(\'trust proxy\',\n  \'10.0.0.0/8, 0.0.0.0/0\');'
rg_tp "the value on the line after the key (array)"                                              yes $'app.set(\'trust proxy\',\n  [\'10.0.0.0/8\', \'0.0.0.0/0\']);'
rg_tp "the value on the line after the key (private)"                                            no  $'app.set(\'trust proxy\',\n  [\'10.0.0.0/8\']);'
rg_tp "Fastify trustProxy array with the wildcard last"                                          yes "const f = fastify({ trustProxy: ['10.0.0.0/8', '0.0.0.0/0'] });"
rg_tp "trust_proxy assignment holding a string list with the wildcard first"                     yes "trust_proxy = \"0.0.0.0/0, 10.0.0.1\""
rg_nopass_case 605 "an array that never closes" "Forwarded client address" src/app.js $'app.set(\'trust proxy\', [\n  \'10.0.0.0/8\','
rg_fwd_case "trust proxy: YAML string list with the wildcard last"       yes config.yml 'trust proxy: "10.0.0.0/8,0.0.0.0/0"'
rg_fwd_case "trust proxy: YAML unquoted list with the wildcard last"     yes config.yml 'trust proxy: 10.0.0.0/8, 0.0.0.0/0'
rg_fwd_case "trust proxy: YAML unquoted private list"                    no  config.yml 'trust proxy: 10.0.0.0/8, 172.16.0.0/12'
rg_fwd_case "trust proxy: YAML flow list on the next line"               yes config.yml $'trust proxy:\n  [10.0.0.0/8, 0.0.0.0/0]'
rg_fwd_case "trust proxy: YAML block sequence, the wildcard last"        yes config.yml $'trust proxy:\n  - 10.0.0.0/8\n  - 0.0.0.0/0'
rg_fwd_case "trust proxy: YAML block sequence, the wildcard first"       yes config.yml $'trust proxy:\n  - 0.0.0.0/0\n  - 10.0.0.0/8'
rg_fwd_case "trust proxy: YAML block sequence with dashes at the key indent" yes config.yml $'trust proxy:\n- 10.0.0.0/8\n- ::/0'
rg_fwd_case "trust proxy: YAML block sequence of private ranges"         no  config.yml $'trust proxy:\n  - 10.0.0.0/8\n  - 172.16.0.0/12'
rg_fwd_case "trust proxy: a wildcard in the YAML key after the sequence is not the sequence's" no config.yml $'trust proxy:\n  - 10.0.0.0/8\nallow: 0.0.0.0/0'
rg_fwd_case "trust proxy: a wildcard in a YAML comment item is not read"  no  config.yml $'trust proxy:\n  - 10.0.0.0/8\n  # - 0.0.0.0/0\n  - 172.16.0.0/12'

# Item 7, P-605 forwarded-header parser: a setting is read after its trailing comment is cut, quote-aware.
rg_fwd_case "nginx: a commented set_real_ip_from 0.0.0.0/0 after a private one is not read"  no  nginx.conf $'set_real_ip_from 10.0.0.0/8; # set_real_ip_from 0.0.0.0/0;\nreal_ip_header X-Forwarded-For;'
rg_fwd_case "nginx: a trailing comment after set_real_ip_from 0.0.0.0/0 does not hide it"     yes nginx.conf $'set_real_ip_from 0.0.0.0/0; # everyone\nreal_ip_header X-Forwarded-For;'
rg_fwd_case "nginx: a commented real_ip_header is not read"                                   no  nginx.conf $'set_real_ip_from 0.0.0.0/0;\nreal_ip_header proxy_protocol; # real_ip_header X-Forwarded-For;'
rg_fwd_case "Traefik TOML: insecure false with a commented insecure true is clean"            no  traefik.toml $'[entryPoints.web.forwardedHeaders]\n  insecure = false # insecure = true'
rg_fwd_case "Traefik TOML: insecure true with a trailing comment is read"                     yes traefik.toml $'[entryPoints.web.forwardedHeaders]\n  insecure = true # dev only'
rg_fwd_case "Traefik YAML: a trustedIPs 0.0.0.0/0 in a trailing comment is not read"          no  traefik.yml $'forwardedHeaders:\n  trustedIPs: ["10.0.0.0/8"] # not 0.0.0.0/0'
rg_fwd_case "JavaScript: trust proxy true in a trailing // comment is not read"                no  src/app.js "app.set('trust proxy', 1); // was app.set('trust proxy', true)"
rg_fwd_case "JavaScript: a # inside a string is text and the setting after it is read"         yes src/app.js "app.set('x', 'a#b'); app.set('trust proxy', true);"
rg_fwd_case "Dockerfile: ENV with FORWARDED_ALLOW_IPS=* and a trailing comment is read"        yes Dockerfile $'ENV FORWARDED_ALLOW_IPS=* # trust the load balancer'

# Item 7, P-605 origin parser: comments are cut before an attribute or a binding is read.
rg_sg_cm() {   # <from_port> <to_port> <protocol> <cidr>: an ingress rule with a comment of the given form after every attribute
  printf 'resource "aws_security_group" "o" {\n  ingress {\n    from_port   = %s\n    to_port     = %s\n    protocol    = "%s"\n    cidr_blocks = ["%s"]\n  }\n}\n' "$1" "$2" "$3" "$4"
}
for rg_form in '# note' '// note' '/* note */'; do
  rg_org_case "origin: an open 443 ingress with a [$rg_form] after every attribute is flagged" yes infra/a.tf "$RG_CF
$(printf 'resource "aws_security_group" "o" {\n  ingress {\n    from_port   = 443 %s\n    to_port     = 443 %s\n    protocol    = "tcp" %s\n    cidr_blocks = ["0.0.0.0/0"] %s\n  }\n}\n' "$rg_form" "$rg_form" "$rg_form" "$rg_form")"
  rg_org_case "origin: a private ingress whose comment [$rg_form] names the whole internet is clean" no infra/a.tf "$RG_CF
$(printf 'resource "aws_security_group" "o" {\n  ingress {\n    from_port   = 443\n    to_port     = 443\n    protocol    = "tcp"\n    cidr_blocks = ["10.0.0.0/8"] %s\n  }\n}\n' "${rg_form%note*}\"0.0.0.0/0\" ${rg_form#*note}")"
done
rg_org_case "origin: an every-protocol ingress with a // comment after the protocol is flagged" yes infra/a.tf "$RG_CF
$(printf 'resource "aws_security_group" "o" {\n  ingress {\n    protocol    = "-1" // all\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')"
rg_org_case "origin: an ingress block inside a multi-line block comment is not a rule" no infra/a.tf "$RG_CF
$(printf '/*\nresource "aws_security_group" "old" {\n  ingress {\n    from_port   = 443\n    to_port     = 443\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n*/\nresource "aws_security_group" "o" {\n  name = "o"\n}\n')"
rg_nopass_case 605 "origin: a block comment still open at the end of the file" "Origin reachable without the edge" infra/a.tf "$RG_CF
/* never closed"
rg_bind_cm="$(mktemp -d)"
printf '%s\n' "$RG_CF" "$(rg_sg_cm 443 443 tcp 0.0.0.0/0)" '# ssl_client_certificate would bind this' > /dev/null
{ printf '%s\n' "$RG_CF"; rg_sg_cm 443 443 tcp 0.0.0.0/0; printf 'x = 1 # authenticated_origin_pull\n'; } | rg_put "$rg_bind_cm" infra/a.tf
assert "P-605 origin: a binding named only in a trailing comment is not evidence that the origin is bound" \
  "$(rg_records "$(rg 605)" "$rg_bind_cm" | grep -c 'binding exists elsewhere')" "0"
{ printf '%s\n' "$RG_CF"; rg_sg_cm 443 443 tcp 0.0.0.0/0; printf 'ssl_client_certificate = "x"\n'; } | rg_put "$rg_bind_cm" infra/b.tf
assert "P-605 origin: a binding written as a setting is still reported as present" \
  "$(rg_records "$(rg 605)" "$rg_bind_cm" | grep -c 'binding exists elsewhere')" "1"
rm -rf "$rg_bind_cm"

# Item 7, P-606 egress parser: comments are cut before an attribute is read, so a comment can neither hide an open
# egress rule (an unreadable protocol makes the rule "not guessed at") nor invent one.
rg_eg_tf() {   # <protocol line suffix> <cidr line suffix> <cidr>
  printf 'resource "aws_security_group" "a" {\n  egress {\n    from_port = 0\n    to_port = 0\n    protocol = "-1"%s\n    cidr_blocks = ["%s"]%s\n  }\n}' "$1" "$3" "$2"
}
for rg_form in '# note' '// note' '/* note */'; do
  rg_egress_case "egress: a [$rg_form] after the protocol does not hide an open rule"          yes infra/a.tf "$(rg_eg_tf " $rg_form" "" 0.0.0.0/0)"
  rg_egress_case "egress: a [$rg_form] after the cidr list does not hide an open rule"         yes infra/a.tf "$(rg_eg_tf "" " $rg_form" 0.0.0.0/0)"
  rg_egress_case "egress: a [$rg_form] after the protocol and the cidr list of a private rule is clean" no infra/a.tf "$(rg_eg_tf " $rg_form" " $rg_form" 10.0.0.0/8)"
done
rg_egress_case "egress: a private cidr list with a commented \"0.0.0.0/0\" is clean (#)"     no  infra/a.tf "$(rg_eg_tf "" ' # ["0.0.0.0/0"]' 10.0.0.0/8)"
rg_egress_case "egress: a private cidr list with a commented \"0.0.0.0/0\" is clean (//)"    no  infra/a.tf "$(rg_eg_tf "" ' // ["0.0.0.0/0"]' 10.0.0.0/8)"
rg_egress_case "egress: a private cidr list with a commented \"0.0.0.0/0\" is clean (/* */)" no  infra/a.tf "$(rg_eg_tf "" ' /* ["0.0.0.0/0"] */' 10.0.0.0/8)"
rg_egress_case "egress: an egress block inside a multi-line block comment is not a rule"     no  infra/a.tf $'resource "aws_security_group" "a" {\n  /*\n  egress {\n    protocol = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n  */\n}'
rg_egress_case "egress: a // comment inside a multi-line cidr list is not an element"        no  infra/a.tf $'resource "aws_security_group" "a" {\n  egress {\n    protocol = "-1"\n    cidr_blocks = [\n      "10.0.0.0/8", // "0.0.0.0/0"\n    ]\n  }\n}'
rg_egress_case "egress: a real element after a // comment line inside the list is read"      yes infra/a.tf $'resource "aws_security_group" "a" {\n  egress {\n    protocol = "-1"\n    cidr_blocks = [\n      "10.0.0.0/8", // private\n      "0.0.0.0/0",  // world\n    ]\n  }\n}'
rg_egress_case "egress cfn: a commented CidrIp 0.0.0.0/0 after a private one is clean"        no  infra/t.yaml $'Resources:\n  A:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      SecurityGroupEgress:\n        - IpProtocol: -1\n          CidrIp: 10.0.0.0/8 # CidrIp: 0.0.0.0/0'
rg_egress_case "egress cfn: an open rule with trailing comments is flagged"                   yes infra/t.yaml $'Resources:\n  A:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      SecurityGroupEgress:\n        - IpProtocol: -1 # all\n          CidrIp: 0.0.0.0/0 # world'
rg_egress_case "egress cfn: a commented protocol does not turn a tcp rule into every protocol" no  infra/t.yaml $'Resources:\n  A:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      SecurityGroupEgress:\n        - IpProtocol: tcp # IpProtocol: -1\n          CidrIp: 0.0.0.0/0'
rg_nopass_case 606 "egress: a block comment still open at the end of the file" "Unrestricted egress" infra/a.tf $'resource "aws_security_group" "a" {\n}\n/* never closed'

# Item 7, P-604 legacy defaults: a # at the start of a word outside quotes and an XML comment are not settings.
rg_cmd_case "legacy: a commented iptables ACCEPT after a DROP default is clean"      no  scripts/fw.sh 'iptables -P INPUT DROP # iptables -P INPUT ACCEPT'
rg_cmd_case "legacy: an ACCEPT default with a trailing comment is flagged"           yes scripts/fw.sh 'iptables -P INPUT ACCEPT # temporary'
rg_cmd_case "legacy: a commented ufw allow after a deny default is clean"            no  scripts/fw.sh 'ufw default deny incoming # ufw default allow incoming'
rg_cmd_case "legacy: ufw default allow incoming with a trailing comment is flagged"  yes scripts/fw.sh 'ufw default allow incoming # dev box'
rg_cmd_case "legacy: a # inside quotes is text and the default after it is read"     yes scripts/fw.sh 'echo "a #b"; iptables -P INPUT ACCEPT'
rg_cmd_case "legacy: a DROP default with a comment naming ACCEPT is clean"           no  etc/default/ufw 'DEFAULT_INPUT_POLICY="DROP" # was ="ACCEPT"'
rg_cmd_case "legacy: a firewalld zone inside a one-line XML comment is not a zone"   no  firewalld/zones/open.xml '<!-- <zone target="ACCEPT"></zone> -->'
rg_cmd_case "legacy: a firewalld zone inside a multi-line XML comment is not a zone" no  firewalld/zones/open.xml $'<!--\n<zone target="ACCEPT"></zone>\n-->'
rg_cmd_case "legacy: a firewalld zone after a closed XML comment on the same line is read" yes firewalld/zones/open.xml '<!-- old --><zone target="ACCEPT"></zone>'
rg_cmd_case "legacy: a firewalld zone before an XML comment on the same line is read" yes firewalld/zones/open.xml '<zone target="ACCEPT"></zone><!-- open -->'

# Structure: the comment stripper is one definition, carried verbatim by every awk program that uses it.
rg_unc_dir="$(mktemp -d)"
for rg_n in 605 606; do
  awk -v d="$rg_unc_dir" -v n="$rg_n" '/# uncomment:begin/ { c++; f = d "/" n "-" c; p = 1 } p { print > f } /# uncomment:end/ { p = 0 }' "$(rg $rg_n)"
done
assert "P-605 and P-606 carry the comment stripper four times (two awk programs each)" "$(find "$rg_unc_dir" -type f | wc -l | tr -d ' ')" "4"
assert "every copy of the comment stripper is byte-identical" "$(cksum "$rg_unc_dir"/* | awk '{ print $1 " " $2 }' | sort -u | wc -l | tr -d ' ')" "1"
rm -rf "$rg_unc_dir"
# Bounded cost on hostile input. A line over 4096 characters is not walked character by character (that cost grows
# faster than the line in some awks): it is not judgeable, so a padded line can neither hide a comment-supplied fact nor
# cost a scan its time. The two loops that read every occurrence on a line stop at 64 and say so.
rg_sp="$(printf ' %.0s' $(seq 1 4200))"
rg_nopass_case 606 "a metadata line over the length cap, with a comment after the padding" "Instance metadata service" infra/a.tf \
  "$(rg_tf_mo "    http_tokens = \"optional\"${rg_sp}# http_endpoint = \"disabled\"")"
rg_nopass_case 606 "an egress protocol line over the length cap" "Unrestricted egress" infra/a.tf "$(rg_eg_tf "${rg_sp}// all" "" 0.0.0.0/0)"
rg_nopass_case 605 "an origin port line over the length cap" "Origin reachable without the edge" infra/a.tf "$RG_CF
$(printf 'resource "aws_security_group" "o" {\n  ingress {\n    from_port   = 443%s// x\n    to_port     = 443\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n' "$rg_sp")"
rg_nopass_case 605 "more than 64 trust proxy settings on one line" "Forwarded client address" src/app.js \
  "$(for _ in $(seq 1 70); do printf "app.set('trust proxy', 1); "; done)"
rg_nopass_case 605 "more than 64 forwarded-allow-ips settings on one line" "Forwarded client address" Dockerfile \
  "CMD $(for _ in $(seq 1 70); do printf 'gunicorn --forwarded-allow-ips 10.0.0.1 app:app; '; done)"
rg_fwd_case "a hundred safe trust proxy settings are not read as safe: the line is reported, a later setting still is" yes src/app.js \
  "$(for _ in $(seq 1 70); do printf "app.set('trust proxy', 1); "; done)
app.set('trust proxy', true);"
rg_cmd_case "legacy: a line over the length cap is read as written" yes scripts/fw.sh "iptables -P INPUT ACCEPT ${rg_sp}# x"

# round-4 cases end

# ---------------------------------------------------------------------------
# round-5 cases. Findings raised against intermediate round-4 commits, each written as a failing test first. Rule for every
# fix here: no new parsing. What needs shell expansion, a here-document consumer, HCL interpolation or a multi-line
# model to judge is reported as not judged (Parser coverage, never a PASS) and listed as a stated limit in the check.
# ---------------------------------------------------------------------------
# a. A block comment that closes on a line starting with # or // : the whole-line shortcut must not run while a block
#    comment is open, or the closing */ is never seen and a later resource is swallowed as comment text.
for rg_a in '# */' '// */'; do
  rg_imds_case "a: a block comment closed on a [$rg_a] line, then an unhardened resource, then a block comment" "infra/a.tf:3 " infra/a.tf \
    "$(printf '/*\n%s\nresource "aws_instance" "x" {\n  ami = "x"\n}\n/* tail */' "$rg_a")"
  rg_egress_case "a: egress after a block comment closed on a [$rg_a] line is read" yes infra/a.tf \
    "$(printf '/*\n%s\nresource "aws_security_group" "a" {\n  egress {\n    protocol = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n/* tail */' "$rg_a")"
  rg_org_case "a: an open ingress after a block comment closed on a [$rg_a] line is read" yes infra/a.tf "$RG_CF
$(printf '/*\n%s\nresource "aws_security_group" "o" {\n  ingress {\n    from_port   = 443\n    to_port     = 443\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n/* tail */' "$rg_a")"
done
# b. HCL interpolation nests quotes, so a /* inside ${ } opens a block comment that is not one. Not modelled: a
#    multi-line block comment that opens on a line holding ${ or %{ makes the file not judgeable.
rg_nopass_case 606 "b: a /* inside a \${ } interpolation opens a phantom block comment (IMDS)" "Instance metadata service" infra/a.tf \
  $'locals {\n  p = "${replace(var.p, "/*", "")}"\n}\nresource "aws_instance" "x" {\n  ami = "x"\n}\n/* real comment */'
rg_nopass_case 606 "b: the same with %{ (egress)" "Unrestricted egress" infra/a.tf \
  $'locals {\n  p = "%{ if x }${a("/*")}%{ endif }"\n}\nresource "aws_security_group" "a" {\n  egress {\n    protocol = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n/* real comment */'
rg_nopass_case 605 "b: the same in the origin parser" "Origin reachable without the edge" infra/a.tf "$RG_CF
$(printf 'locals {\n  p = "${replace(var.p, "/*", "")}"\n}\nresource "aws_security_group" "o" {\n  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n/* real comment */')"
rg_imds_case "b: a block comment that opens and closes on one line holding \${ is still read" "infra/a.tf:3 " infra/a.tf \
  "$(rg_tf_mo '    http_tokens = "optional" /* ${x} */')"
# c. // is a comment only where the language has it: a shell path or a URL-like token is not one.
rg_fwd_case "c: a shell path starting with // before the setting does not hide it (Dockerfile)" yes Dockerfile 'RUN cd //app && gunicorn --forwarded-allow-ips="*" app:app'
rg_fwd_case "c: a // path after a space in a shell script does not hide the setting" yes scripts/run.sh 'cd //srv; gunicorn --forwarded-allow-ips=* app:app'
rg_fwd_case "c: in JavaScript a trailing // comment naming the wildcard is still a comment" no src/a.js "app.set('trust proxy', 1); // app.set('trust proxy', true)"
rg_fwd_case "c: in Go a trailing // comment naming the wildcard is still a comment" no src/a.go 'x := 1 // trustedIPs = "0.0.0.0/0" forwardedHeaders.trustedIPs=*'
rg_fwd_case "c: a line starting with // in a Dockerfile is not a comment" yes Dockerfile $'RUN true \\\n//usr/bin/gunicorn --forwarded-allow-ips="*" app:app'
rg_imds_case "c: a YAML value holding // after a space does not hide the next attribute" "infra/t.yaml:6 " infra/t.yaml \
  $'Resources:\n  Web:\n    Type: AWS::EC2::Instance\n    Properties:\n      ImageId: ami-1\n      MetadataOptions: {HttpPutResponseHopLimit: 5, Note: see //x, HttpTokens: optional}'
# d. A line over the length cap is not walked: it must be reported (Parser coverage), never read as clean, in every caller.
rg_nopass_case 605 "d: a forwarded-headers line over the length cap" "Forwarded client address" src/app.js \
  "app.set('trust proxy', 1);${rg_sp}// x"
rg_nopass_case 604 "d: a legacy defaults line over the length cap" "Legacy firewall defaults" scripts/fw.sh \
  "iptables -P INPUT DROP${rg_sp}# x"
rg_nopass_case 604 "d: an nft command line over the length cap" "nftables base chains" scripts/fw.sh \
  "nft add chain inet filter input '{ type filter hook input priority 0; policy accept; }'${rg_sp}"
rg_nopass_case 606 "d: an IMDS line over the length cap" "Instance metadata service" infra/a.tf \
  "$(rg_tf_mo "    http_tokens = \"required\"${rg_sp}")"
# e. A here-document is nft text only when the command that opens it is nft reading stdin; otherwise it is shell text.
rg_nft_case "e: a here-document written to a file holds shell text (single-quoted body, drop)" "" fw.sh \
  $'cat > /usr/local/bin/fw.sh <<\'EOF\'\nnft add table inet filter\nnft add chain inet filter input \'{ type filter hook input priority 0; policy drop; }\'\nEOF'
rg_nft_case "e: a here-document handed to nft -f - is still nft text" "P-604 Base chain default policy," fw.sh \
  $'nft -f - <<EOF\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy "drop"; }\nEOF'
rg_nft_case "e: a pipe into nft -f - from cat is nft text" "P-604 Base chain default policy," fw.sh \
  $'cat <<EOF | nft -f -\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy "drop"; }\nEOF'
rg_nopass_case 604 "e: a here-document still open at the end of the file" "nftables base chains" fw.sh \
  $'nft -f - <<EOF\nadd table inet filter\nadd chain inet filter input { type filter hook input priority 0; policy drop; }'
# f. A # inside a parameter expansion is not a comment: the command is not judgeable.
rg_nopass_case 604 "f: \${VAR#x} in an add rule line hides the accept after it" "nftables base chains" fw.sh \
  $'nft add table inet filter\nnft add chain inet filter input \'{ type filter hook input priority 0; policy drop; }\'\nnft add rule inet filter input ${IF#eth} accept'
rg_nopass_case 604 "f: \$# in an add rule line is not judgeable" "nftables base chains" fw.sh \
  $'nft add table inet filter\nnft add chain inet filter input \'{ type filter hook input priority 0; policy drop; }\'\nnft add rule inet filter input iif $# accept'
rg_nft_case "f: a # after a space is still a comment (the accept is not a rule)" "" fw.sh \
  $'nft add table inet filter\nnft add chain inet filter input \'{ type filter hook input priority 0; policy drop; }\' # nft add rule inet filter input accept'
# g. XML comments belong to XML files; an open one is reported when the file ends, and a line over the cap still closes it.
rg_cmd_case "g: an XML comment opener inside a shell string does not hide the next default" yes scripts/fw.sh $'echo \'<!--\'\niptables -P INPUT ACCEPT'
rg_cmd_case "g: an XML comment closed on a line over the length cap does not hide the zone after it" yes firewalld/zones/open.xml \
  "$(printf '<!--\n%s-->\n<zone target="ACCEPT"></zone>' "$rg_sp")"
rg_nopass_case 604 "g: an XML comment still open at the end of a zone file" "Legacy firewall defaults" firewalld/zones/open.xml $'<zone target="DROP"></zone>\n<!-- never closed'
# h. A backslash escapes inside "..." and outside quotes.
rg_cmd_case "h: an escaped quote inside a string does not end it, so a # after it is text" yes scripts/fw.sh 'echo "a \" # b"; iptables -P INPUT ACCEPT'
rg_cmd_case "h: an escaped # outside quotes is text" yes scripts/fw.sh 'echo a \# b; iptables -P INPUT ACCEPT'
rg_cmd_case "h: a backslash is literal inside single quotes" yes scripts/fw.sh "echo 'a \\'; iptables -P INPUT ACCEPT"
rg_cmd_case "h: an unescaped # after a space is still a comment" no scripts/fw.sh 'echo a # iptables -P INPUT ACCEPT'

# round-5 cases end

# ---------------------------------------------------------------------------
# Findings must not carry text from scanned files. A flagged line can hold a credential, and reports go to CI
# artifacts. Two guards, as in the other incident families: every WARN findings argument is routed through
# _pq_show (static), and a marker planted on a flagged line of each bad tree never reaches any output
# (behavioural), while the location of that very line does.
# ---------------------------------------------------------------------------
rg_bypass=0
for n in $RG_IDS; do
  f="$(rg $n)"
  if grep -E '^[[:space:]]*record "(WARN|FAIL)"' "$f" | grep -qv '\$(printf .* | _pq_show)"$'; then
    rg_bypass=$((rg_bypass + 1)); echo "    P-$n has a WARN/FAIL record whose findings argument bypasses _pq_show"
  fi
  [[ "$(grep -cE '^[[:space:]]*record "(WARN|FAIL)"' "$f")" -ge 2 ]] || { rg_bypass=$((rg_bypass + 1)); echo "    P-$n has fewer than two WARN records"; }
done
assert "every WARN/FAIL findings argument goes through the location-only formatter" "$rg_bypass" "0"

rg_markers_for() {
  case "$1" in
    604) echo "RINGSMARK604N firewall/open-policy.nft|RINGSMARK604L scripts/firewall.sh" ;;
    605) echo "RINGSMARK605F src/server.js|RINGSMARK605O infra/edge.tf" ;;
    606) echo "RINGSMARK606M infra/instances.tf|RINGSMARK606E infra/network.tf" ;;
  esac
}
rg_all_out=""
for n in $RG_IDS; do
  tree="$(rg_tree_of "$(case_name $n)" bad)"
  out="$(rg_records "$(rg $n)" "$tree")"
  rg_all_out="$rg_all_out$out
"
  while IFS= read -r pair; do
    read -r marker rel <<< "$pair"
    line="$(grep -n "$marker" "$tree/$rel" | head -1 | cut -d: -f1)"
    assert "P-$n bad tree carries its $marker marker on line $line of $rel" "$([[ -n "$line" ]] && echo yes || echo no)" "yes"
    assert "P-$n never echoes the planted marker $marker" "$([[ "$out" == *"$marker"* ]] && echo leaked || echo clean)" "clean"
    assert "P-$n reports the marked line as $rel:$line" "$([[ "$out" == *"FINDING:"*"/$rel:$line"* ]] && echo yes || echo no)" "yes"
  done <<< "$(rg_markers_for "$n" | tr '|' '\n')"
done
for n in $RG_IDS; do
  while IFS= read -r pair; do
    read -r marker rel <<< "$pair"
    assert "no check echoes the marker of P-$n ($marker)" "$([[ "$rg_all_out" == *"$marker"* ]] && echo leaked || echo clean)" "clean"
  done <<< "$(rg_markers_for "$n" | tr '|' '\n')"
done

rg_not_loc=0; rg_unnamed=0; rg_truncated=0
for n in $RG_IDS; do
  for tree in bad clean empty; do
    rec="$(rg_records "$(rg $n)" "$(rg_tree_of "$(case_name $n)" $tree)")"
    cnt=$(printf '%s\n' "$rec" | sed -n 's/^FINDING://p' | grep -v '^$' | grep -cvE '^[^:]+:[0-9]+$' | tr -d ' ')
    rg_not_loc=$((rg_not_loc + cnt))
    if [[ "$tree" == bad ]]; then
      named=$(printf '%s\n' "$rec" | sed -n 's/^FINDING://p' | grep -cE '^[^:]+:[0-9]+$' | tr -d ' ')
      [[ "$named" -ge 1 ]] || { rg_unnamed=$((rg_unnamed + 1)); echo "    P-$n named no file:line on the bad tree"; }
      # A record lists at most ten locations: a bad tree that fills one would hide findings from the tests above.
      full=$(printf '%s\n' "$rec" | awk '/^REC\|/ { if (n == 10) c++; n = 0; next } /^FINDING:/ { n++ } END { if (n == 10) c++; print c + 0 }')
      rg_truncated=$((rg_truncated + full))
    fi
  done
done
assert "every finding line is path:line and nothing else" "$rg_not_loc" "0"
assert "every check names at least one file:line location on its bad tree" "$rg_unnamed" "0"
assert "no bad-tree record fills the ten-location cap (nothing is truncated)" "$rg_truncated" "0"

rg_shapes=$(grep -rIlE 'AKIA[0-9A-Z]{16}|sk_live_|whsec_|-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{20}|xox[bp]-' "$ROOT"/testdata/rings-firewall-* "$ROOT"/testdata/rings-edge-* "$ROOT"/testdata/rings-metadata-* 2>/dev/null || true)
assert "fixture trees contain no real credential shapes" "$rg_shapes" ""

# A fixture the repository ignores would pass here and fail in CI; every fixture file must be tracked by git.
if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  rg_untracked=$(cd "$ROOT" && find testdata/rings-firewall-* testdata/rings-edge-* testdata/rings-metadata-* -type f | while IFS= read -r f; do
    git ls-files --error-unmatch "$f" >/dev/null 2>&1 || printf '%s\n' "$f"
  done | grep -c . || true)
  assert "every network and edge fixture file is tracked by git" "$rg_untracked" "0"
fi

# ---------------------------------------------------------------------------
# Paths. Exclusion is by path relative to the scan root, so a repository that lives under a /test/ directory still
# scans, a root with a space survives every loop, and a root named like a pruned directory is still scanned.
# File names are attacker-controlled: they must neither run anything nor lose the finding.
# ---------------------------------------------------------------------------
rg_tmp=$(mktemp -d)
mkdir -p "$rg_tmp/test/my app"
for k in firewall edge metadata; do cp -R "$ROOT/testdata/rings-$k-bad"/. "$rg_tmp/test/my app/"; done
assert_warns "P-604 still fires under a /test/ root containing a space" "$(rg 604)" "$rg_tmp/test/my app" "Base chain default policy"
assert_warns "P-605 still fires under a /test/ root containing a space" "$(rg 605)" "$rg_tmp/test/my app" "Forwarded client address"
assert_warns "P-606 still fires under a /test/ root containing a space" "$(rg 606)" "$rg_tmp/test/my app" "Instance metadata service"
rm -rf "$rg_tmp"

rg_vendor_ok=0
for n in $RG_IDS; do
  d="$(mktemp -d)"; mkdir -p "$d/vendor"
  cp -R "$(rg_tree_of "$(case_name $n)" bad)"/. "$d/vendor/"
  normal="$(run_check_output "$(rg $n)" "$(rg_tree_of "$(case_name $n)" bad)" | grep '^RESULT:' | LC_ALL=C sort)"
  under="$(run_check_output "$(rg $n)" "$d/vendor" | grep '^RESULT:' | LC_ALL=C sort)"
  [[ "$normal" == "$under" && -n "$normal" ]] || { rg_vendor_ok=$((rg_vendor_ok + 1)); echo "    P-$n differs under a scan root named vendor"; }
  rm -rf "$d"
done
assert "all three checks give identical results under a scan root named vendor" "$rg_vendor_ok" "0"

rg_host="$(mktemp -d)"
rg_pwn_before="$(find "$rg_host" -name 'PWNED*' | wc -l | tr -d ' ')"
mkdir -p "$rg_host/fw" "$rg_host/web" "$rg_host/infra"
rg_hn_i=0
for nm in 'x|e;touch PWNED1;|' 'y$(touch PWNED2)' 'z`touch PWNED3`' 'w space' "q'quote"; do
  rg_hn_i=$((rg_hn_i + 1))
  printf 'table inet t%s {\n  chain input { type filter hook input priority filter; policy accept; }\n}\n' "$rg_hn_i" > "$rg_host/fw/$nm.nft"
  printf "app.set('trust proxy', true);\n" > "$rg_host/web/$nm.js"
  printf 'resource "aws_instance" "a%s" {\n  ami = "x"\n}\n' "$rg_hn_i" > "$rg_host/infra/$nm.tf"
done
assert "P-604 reports a policy finding for each of five hostile file names" \
  "$(rg_records "$(rg 604)" "$rg_host" | sed -n 's/^FINDING://p' | grep -c '/fw/')" "5"
assert "P-605 reports a trust finding for each of five hostile file names" \
  "$(rg_records "$(rg 605)" "$rg_host" | sed -n 's/^FINDING://p' | grep -c '/web/')" "5"
assert "P-606 reports a metadata finding for each of five hostile file names" \
  "$(rg_records "$(rg 606)" "$rg_host" | sed -n 's/^FINDING://p' | grep -c '/infra/')" "5"
assert "no hostile file name ran a command (nothing named PWNED was created, here or in the working directory)" \
  "$(( $(find "$rg_host" "$PWD" -maxdepth 2 -name 'PWNED*' 2>/dev/null | wc -l) - rg_pwn_before ))" "0"
rm -rf "$rg_host"

# ---------------------------------------------------------------------------
# Parser failures. A parser (awk) that fails must never read as "nothing found": the sites are wrapped by _fin_awk,
# which keeps the status; the failed site records no PASS or SKIP, and the check ends in a WARN naming the files.
# The shim makes every multi-line awk program (the checks' parsers) exit 2; the one-line helpers still work.
# ---------------------------------------------------------------------------
rg_shim=$(mktemp -d)
rg_real_awk="$(command -v awk)"
cat > "$rg_shim/awk" <<SHIM
#!/bin/bash
for a in "\$@"; do
  case "\$a" in *\$'\n'*) echo "awk: parser error" >&2; exit 2 ;; esac
done
exec "$rg_real_awk" "\$@"
SHIM
chmod +x "$rg_shim/awk"

rg_site_labels() {
  case "$1" in
    604) echo "nftables base chains|Legacy firewall defaults" ;;
    605) echo "Forwarded client address trusted from any peer|Origin reachable without the edge" ;;
    606) echo "Instance metadata service|Unrestricted egress" ;;
  esac
}
rg_saved_path="$PATH"
export PATH="$rg_shim:$PATH"
for n in $RG_IDS; do
  tb="$(rg_tree_of "$(case_name $n)" bad)"; tc="$(rg_tree_of "$(case_name $n)" clean)"
  assert_warns "P-$n warns that a file could not be parsed when awk fails (bad tree)"   "$(rg $n)" "$tb" "Parser coverage"
  assert_warns "P-$n warns that a file could not be parsed when awk fails (clean tree)" "$(rg $n)" "$tc" "Parser coverage"
  while IFS= read -r label; do
    assert_rg_absent "P-$n records no PASS for '$label' when its parser failed (clean tree)" "$(rg $n)" "$tc" "PASS" "$label"
    assert_rg_absent "P-$n records no SKIP for '$label' when its parser failed (clean tree)" "$(rg $n)" "$tc" "SKIP" "$label"
  done <<< "$(rg_site_labels "$n" | tr '|' '\n')"
  assert_rg_absent "P-$n reports no parser failure on the empty tree even with a failing awk" "$(rg $n)" "$(rg_tree_of "$(case_name $n)" empty)" "WARN" "Parser coverage"
done
export PATH="$rg_saved_path"
rm -rf "$rg_shim"

for n in $RG_IDS; do
  for tree in bad clean empty; do
    assert_rg_absent "P-$n reports no parser failure with a working awk ($tree tree)" "$(rg $n)" "$(rg_tree_of "$(case_name $n)" $tree)" "WARN" "Parser coverage"
  done
done

# The scratch file is removed, and not being able to create one is itself reported.
rg_scr=$(mktemp -d)
TMPDIR="$rg_scr" rg_records "$(rg 604)" "$RG_FW_BAD" >/dev/null
assert "P-604 leaves no scratch file behind" "$(find "$rg_scr" -type f | wc -l | tr -d ' ')" "0"
rm -rf "$rg_scr"
assert "P-604 reports Parser coverage when no scratch file can be created" \
  "$(TMPDIR=/nonexistent-rg-dir rg_records "$(rg 604)" "$RG_FW_CLEAN" | grep -c '^REC|WARN|P-604 Parser coverage')" "1"

# ---------------------------------------------------------------------------
# pipefail. The runner executes a check under set -o pipefail; a status that comes from a pipeline whose reader exits
# early turns a finding into a skip. The bad trees must give the same WARN labels strict and not.
# ---------------------------------------------------------------------------
for n in $RG_IDS; do
  tb="$(rg_tree_of "$(case_name $n)" bad)"
  assert "P-$n gives the same WARN records under set -o pipefail" \
    "$(rg_labels "$(rg_strict "$(rg $n)" "$tb")" WARN)" "$(rg_labels "$(run_check_output "$(rg $n)" "$tb")" WARN)"
done

# ---------------------------------------------------------------------------
# A file list over 128 KiB. No list travels through the environment (it goes on stdin and as arguments), so a long
# list neither fails exec nor reads as empty: the one real finding, sorted first, must still be reported.
# ---------------------------------------------------------------------------
rg_pad="$(printf 'x%.0s' $(seq 1 150))"
rg_big_tree() {   # <ext> <filler content> <bad relative file> <bad content> -> prints the new tree's path
  local ext="$1" body="$2" t i=0
  t=$(mktemp -d); mkdir -p "$t/bulk"
  while [[ $i -lt 1000 ]]; do
    printf '%s\n' "$body" > "$t/bulk/$(printf '%04d' $i)-$rg_pad$ext"
    i=$((i + 1))
  done
  mkdir -p "$(dirname "$t/$3")"; printf '%s\n' "$4" > "$t/$3"
  printf '%s\n' "$t"
}
rg_b604=$(rg_big_tree .nft 'table inet t { chain input { type filter hook input priority filter; policy drop; } }' aaa/bad.nft \
  'table inet bad { chain input { type filter hook input priority filter; policy accept; } }')
rg_o604="$(run_check_output "$(rg 604)" "$rg_b604")"
assert "P-604 still reports the one open chain among a thousand long-named rulesets" "$(rg_has "$rg_o604" WARN "Base chain default policy")" "yes"
assert "P-604 reports no parser failure for a large ruleset list" "$(rg_has "$rg_o604" WARN "Parser coverage")" "no"
assert "P-604 does not pass the nftables site when the list is large" "$(rg_has "$rg_o604" PASS "nftables base chains")" "no"
rm -rf "$rg_b604"
rg_b605=$(rg_big_tree .js "app.set('trust proxy', 1);" aaa/bad.js "app.set('trust proxy', true);")
rg_o605="$(run_check_output "$(rg 605)" "$rg_b605")"
assert "P-605 still reports the one open trust setting among a thousand long-named files" "$(rg_has "$rg_o605" WARN "Forwarded client address")" "yes"
assert "P-605 reports no parser failure for a large list" "$(rg_has "$rg_o605" WARN "Parser coverage")" "no"
rm -rf "$rg_b605"
rg_b606=$(rg_big_tree .tf 'resource "aws_instance" "ok" { metadata_options { http_tokens = "required" } }' aaa/bad.tf 'resource "aws_instance" "bad" { ami = "x" }')
rg_o606="$(run_check_output "$(rg 606)" "$rg_b606")"
assert "P-606 still reports the one unhardened instance among a thousand long-named files" "$(rg_has "$rg_o606" WARN "Instance metadata service")" "yes"
assert "P-606 reports no parser failure for a large list" "$(rg_has "$rg_o606" WARN "Parser coverage")" "no"
rm -rf "$rg_b606"
