# shellcheck shell=bash
###############################################################################
# tests/lib/test_defi_incident_checks.sh — Behavioural tests for the DeFi and
# bridge incident family, P-391..P-394
#
# Relies on assert, assert_contains, assert_true, assert_warns/assert_passes/
# assert_skips and run_check_output from run-tests.sh and _check_harness.sh
# (loaded first). Modelled on test_pqc_checks.sh.
#
# Three fixture trees under testdata/ (not tests/, which the checks exclude):
#   defi-bad    every check has something to find, in each language it covers
#   defi-clean  the handled counterparts, plus the look-alikes that cause false
#               positives in this domain (a block-confirmation count of 1, a UI
#               threshold of 1, a testnet path, a retired market beside an
#               active one, an AMM pair that reads its own balance, Solidity
#               abi.encodePacked) and tests/ and test/ directories that use
#               the flagged patterns on purpose
#   defi-empty  prose only, no code
###############################################################################

echo "--- DeFi and bridge incident check tests ---"

source "$ROOT/lib/check_metadata.sh"

DF_CHECKS="$ROOT/checks"
DF_BAD="$ROOT/testdata/defi-bad"
DF_CLEAN="$ROOT/testdata/defi-clean"
DF_EMPTY="$ROOT/testdata/defi-empty"

DF_IDS="391 392 393 394"

dfc() { ls "$DF_CHECKS"/"$1"-*.sh | head -1; }

# assert_df_quiet <description> <check_file> <fixture_dir>
# No WARN and no FAIL: the false-positive guard.
assert_df_quiet() {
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

# df_full <check_file> <fixture_dir>
# Prints every record as "REC:status | label | detail" and every findings line as "LOC:<line>".
df_full() {
  _HARNESS_FIXTURE="$2" _HARNESS_CHECK="$1" "${BASH:-bash}" --noprofile --norc <<'DFFULL' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf 'REC:%s | %s | %s\n' "$1" "$2" "$3"; [[ -n "${4:-}" ]] && printf '%s\n' "$4" | sed 's/^/LOC:/'; return 0; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
DFFULL
}

# ---------------------------------------------------------------------------
# Structure: the shared helper block is byte-identical in every check and to
# checks/361's, and the metadata contract holds.
# ---------------------------------------------------------------------------
df_ref_sum=$(sed -n '/# --- pqc-common:begin/,/# --- pqc-common:end/p' "$(dfc 361)" | sed '1d;$d' | cksum)
df_begin='# --- scan-common:begin (byte-identical in every incident-family check; the family test enforces it)'
df_ref_nonempty="false"; [[ -n "$(sed -n '/# --- pqc-common:begin/,/# --- pqc-common:end/p' "$(dfc 361)" | sed '1d;$d')" ]] && df_ref_nonempty="true"
assert_true "the reference helper block in P-361 is non-empty" "$df_ref_nonempty"
for n in $DF_IDS; do
  sum=$(sed -n '/# --- scan-common:begin/,/# --- scan-common:end/p' "$(dfc $n)" | sed '1d;$d' | cksum)
  assert "P-$n helper block body is byte-identical to P-361's" "$sum" "$df_ref_sum"
  assert "P-$n has exactly one begin marker, spelled as the family test expects" \
    "$(grep -cxF "$df_begin" "$(dfc $n)" | tr -d ' ')" "1"
  assert "P-$n has exactly one end marker" "$(grep -cxF '# --- scan-common:end' "$(dfc $n)" | tr -d ' ')" "1"
  assert "P-$n does not carry the pqc marker lines" "$(grep -c 'pqc-common' "$(dfc $n)" | tr -d ' ')" "0"
done

for n in $DF_IDS; do
  parse_check_metadata "$(dfc $n)"
  assert "P-$n id matches its filename"                  "$META_ID" "P-$n"
  assert "P-$n declares every required metadata field"   "$(validate_check_metadata "$(dfc $n)" 2>/dev/null && echo yes || echo no)" "yes"
  assert "P-$n is tagged incident-2026"                  "$([[ ",$META_TAGS," == *,incident-2026,* ]] && echo yes || echo no)" "yes"
  assert "P-$n is tagged defi-bridge"                    "$([[ ",$META_TAGS," == *,defi-bridge,* ]] && echo yes || echo no)" "yes"
  assert "P-$n is a free-tier static-grep check"         "$META_MIN_TIER/$META_RUNTIME_CLASS/$META_LANGUAGES" "free/static-grep/any"
  assert "P-$n ships as version 1.0.0 added in 1.9.0"    "$META_VERSION/$META_ADDED_IN" "1.0.0/1.9.0"
  assert "P-$n is attributed to the maintainers"         "$META_AUTHOR_NAME/$META_AUTHOR_GITHUB" "Preston-Check Maintainers/prestoncheck"
  assert "P-$n declares an OWASP SC Top 10 2025 control" "$([[ "$META_FRAMEWORKS" == *OWASP-SC-Top-10:2025:SC[0-1][0-9]* ]] && echo yes || echo no)" "yes"
  assert "P-$n declares a CWE"                           "$([[ "$META_CWE" =~ ^[0-9]+$ ]] && echo yes || echo no)" "yes"
  assert "P-$n origin says the account is reported"      "$([[ "$META_ORIGIN" == *eported* ]] && echo yes || echo no)" "yes"
  assert "P-$n id is declared by exactly one check"      "$(grep -rl "^id: P-$n\$" "$DF_CHECKS" | wc -l | tr -d ' ')" "1"
done
assert "P-393 declares a high false-positive rate" "$(parse_check_metadata "$(dfc 393)"; echo "$META_FALSE_POSITIVE_RATE")" "high"

# ---------------------------------------------------------------------------
# Bad tree: every check finds something, at the expected status.
# ---------------------------------------------------------------------------
assert_warns "P-391 bad: one required DVN and no optional threshold"        "$(dfc 391)" "$DF_BAD" "LayerZero DVN quorum"
assert_warns "P-391 bad: bridge or messaging quorum of 1"                   "$(dfc 391)" "$DF_BAD" "Bridge verifier threshold"
assert_warns "P-391 bad: verifier on a single RPC endpoint"                 "$(dfc 391)" "$DF_BAD" "Verifier RPC redundancy"

assert_warns "P-392 bad: mint amount taken from the caller or a signer"     "$(dfc 392)" "$DF_BAD" "Mint amount bound"
assert_warns "P-392 bad: KMS signing key for a mint role with no condition" "$(dfc 392)" "$DF_BAD" "Mint signer policy"

assert_warns "P-393 bad: raw concatenation before hashing"                  "$(dfc 393)" "$DF_BAD" "Ambiguous message construction"

assert_warns "P-394 bad: exchange rate from balanceOf(address(this))"       "$(dfc 394)" "$DF_BAD" "Balance-derived exchange rate"
assert_warns "P-394 bad: empty-market shares with no seed"                  "$(dfc 394)" "$DF_BAD" "Empty-market share minting"
assert_warns "P-394 bad: slot0 and Curve spot valuation"                    "$(dfc 394)" "$DF_BAD" "Spot-price valuation"
assert_warns "P-394 bad: collateral factor on a retired market"             "$(dfc 394)" "$DF_BAD" "Collateral on retired market"

# Each finding names its location. These files are the planted sites; the healthy neighbours are not blamed.
df_loc() { df_full "$(dfc "$1")" "$DF_BAD" | sed -n 's/^LOC://p' | sed "s|^$DF_BAD/||"; }
loc391="$(df_loc 391)"; loc392="$(df_loc 392)"; loc393="$(df_loc 393)"; loc394="$(df_loc 394)"
for site in bridge/layerzero.config.ts:9 bridge/ConfigureOApp.s.sol:20 bridge/hyperlane-ism.yaml:6 bridge/deploy-ntt.ts:3 \
            verifier/attester.ts:4 verifier/dvn.config.json:4; do
  assert_contains "P-391 locates $site" "$loc391" "$site"
done
for site in contracts/Minter.sol:10 contracts/Minter.sol:14 programs/bridge_mint.rs:2 sources/wrapped.move:3 \
            x/bridge/keeper/mint.go:4 infra/mint-signer.tf:2; do
  assert_contains "P-392 locates $site" "$loc392" "$site"
done
for site in relayer/message.go:10 relayer/message.ts:5 relayer/message.rs:4 relayer/message.py:6 relayer/Message.java:7; do
  assert_contains "P-393 locates $site" "$loc393" "$site"
done
for site in contracts/LendingMarket.sol:13 contracts/LendingMarket.sol:17 contracts/Valuation.sol:12 contracts/Valuation.sol:15 \
            contracts/Valuation.sol:16 config/markets.json:5 config/markets.json:10 config/markets.yaml:4 \
            config/markets.toml:3 script/Retire.s.sol:7; do
  assert_contains "P-394 locates $site" "$loc394" "$site"
done
assert "P-392 does not blame the unused supply constant beside the mint paths" \
  "$([[ "$loc392" == *Minter.sol:7* || "$loc392" == *Minter.sol:8* ]] && echo blamed || echo clear)" "clear"
assert "P-394 does not blame the healthy neighbour in YAML" "$([[ "$loc394" == *config/markets.yaml:7* ]] && echo blamed || echo clear)" "clear"
assert "P-394 does not blame the healthy neighbour in TOML" "$([[ "$loc394" == *config/markets.toml:7* ]] && echo blamed || echo clear)" "clear"

# ---------------------------------------------------------------------------
# Clean tree: the handled counterpart passes where there is a PASS path...
# ---------------------------------------------------------------------------
assert_passes "P-391 clean: DVN quorum with two required verifiers or an optional threshold" "$(dfc 391)" "$DF_CLEAN" "LayerZero DVN quorum"
assert_passes "P-391 clean: three-of-five validator threshold"              "$(dfc 391)" "$DF_CLEAN" "Bridge verifier threshold"
assert_passes "P-391 clean: quorum of fallback providers"                   "$(dfc 391)" "$DF_CLEAN" "Verifier RPC redundancy"
assert_passes "P-392 clean: caps, payment, Merkle leaf and internal helper" "$(dfc 392)" "$DF_CLEAN" "Mint amount bound"
assert_passes "P-392 clean: signing key restricted by a condition"          "$(dfc 392)" "$DF_CLEAN" "Mint signer policy"
assert_passes "P-393 clean: length-prefixed fields"                         "$(dfc 393)" "$DF_CLEAN" "Ambiguous message construction"
assert_passes "P-394 clean: assets counted in storage or offset virtually"  "$(dfc 394)" "$DF_CLEAN" "Balance-derived exchange rate"
assert_passes "P-394 clean: first shares locked or offset"                  "$(dfc 394)" "$DF_CLEAN" "Empty-market share minting"
assert_passes "P-394 clean: TWAP price and keeper-only update"              "$(dfc 394)" "$DF_CLEAN" "Spot-price valuation"
assert_passes "P-394 clean: retired market beside an active one"            "$(dfc 394)" "$DF_CLEAN" "Collateral on retired market"

# ...and, for every check, raises nothing at all. This is the false-positive
# guard: the clean tree holds a block-confirmation count of 1, a UI threshold of
# 1, a testnet ISM, an AMM pair, abi.encodePacked, and tests/ and test/
# directories using the flagged patterns on purpose.
for n in $DF_IDS; do
  assert_df_quiet "P-$n clean tree raises no WARN or FAIL" "$(dfc $n)" "$DF_CLEAN"
done

# ---------------------------------------------------------------------------
# Empty tree: nothing relevant means nothing to report.
# ---------------------------------------------------------------------------
assert_skips "P-391 empty tree: not applicable" "$(dfc 391)" "$DF_EMPTY" "Bridge verifier quorum"
assert_skips "P-392 empty tree: not applicable" "$(dfc 392)" "$DF_EMPTY" "Mint amount trust"
assert_skips "P-393 empty tree: not applicable" "$(dfc 393)" "$DF_EMPTY" "Ambiguous message construction"
assert_skips "P-394 empty tree: not applicable" "$(dfc 394)" "$DF_EMPTY" "Lending fork valuation"
for n in $DF_IDS; do
  assert_df_quiet "P-$n empty tree raises no WARN or FAIL" "$(dfc $n)" "$DF_EMPTY"
done

# ---------------------------------------------------------------------------
# Path handling: exclusion and the testnet filter work on the path relative to
# the scan root, and a root containing a space survives every loop and xargs.
# ---------------------------------------------------------------------------
df_tmp=$(mktemp -d)
mkdir -p "$df_tmp/test/testnet/my app"
cp -R "$DF_BAD"/. "$df_tmp/test/testnet/my app/"
df_root="$df_tmp/test/testnet/my app"
assert_warns "P-391 still fires when the root sits under /test/testnet/ and contains a space (DVN arrays)" \
  "$(dfc 391)" "$df_root" "LayerZero DVN quorum"
assert_warns "P-391 still fires there for the threshold gate loop"     "$(dfc 391)" "$df_root" "Bridge verifier threshold"
assert_warns "P-391 still fires there for the RPC redundancy loop"     "$(dfc 391)" "$df_root" "Verifier RPC redundancy"
assert_warns "P-392 still fires there (function extraction)"           "$(dfc 392)" "$df_root" "Mint amount bound"
assert_warns "P-392 still fires there (infrastructure loop)"           "$(dfc 392)" "$df_root" "Mint signer policy"
assert_warns "P-393 still fires there"                                 "$(dfc 393)" "$df_root" "Ambiguous message construction"
assert_warns "P-394 still fires there (rate and empty-market loop)"    "$(dfc 394)" "$df_root" "Balance-derived exchange rate"
assert_warns "P-394 still fires there (spot and NAV loop)"             "$(dfc 394)" "$df_root" "Spot-price valuation"
assert_warns "P-394 still fires there (stanza pairing)"                "$(dfc 394)" "$df_root" "Collateral on retired market"
rm -rf "$df_tmp"

# ---------------------------------------------------------------------------
# Exclusion is not vacuous: the files that tests/ and test/ hold in the clean
# tree are skipped in place and fire as soon as they live outside a test dir.
# ---------------------------------------------------------------------------
df_in=$(mktemp -d); df_out=$(mktemp -d)
mkdir -p "$df_in/tests" "$df_in/test" "$df_out/app"
cp "$DF_CLEAN/tests/layerzero.fixture.ts" "$DF_CLEAN/tests/message_test.go" "$df_in/tests/"
cp "$DF_CLEAN/test/MockToken.sol" "$DF_CLEAN/test/MarketMock.sol" "$df_in/test/"
cp "$DF_CLEAN/tests/layerzero.fixture.ts" "$df_out/app/"
cp "$DF_CLEAN/tests/message_test.go" "$df_out/app/message.go"
cp "$DF_CLEAN/test/MockToken.sol" "$DF_CLEAN/test/MarketMock.sol" "$df_out/app/"
assert_skips "P-391 skips a single-DVN config that lives under tests/"            "$(dfc 391)" "$df_in" "Bridge verifier quorum"
assert_skips "P-392 skips an unbounded mint that lives under test/"               "$(dfc 392)" "$df_in" "Mint amount trust"
assert_skips "P-393 skips a raw join and hash that lives under tests/"            "$(dfc 393)" "$df_in" "Ambiguous message construction"
assert_skips "P-394 skips a balance-derived rate that lives under test/"          "$(dfc 394)" "$df_in" "Lending fork valuation"
assert_warns "P-391 flags the same single-DVN config outside a test directory"    "$(dfc 391)" "$df_out" "LayerZero DVN quorum"
assert_warns "P-392 flags the same unbounded mint outside a test directory"       "$(dfc 392)" "$df_out" "Mint amount bound"
assert_warns "P-393 flags the same raw join and hash outside a test directory"    "$(dfc 393)" "$df_out" "Ambiguous message construction"
assert_warns "P-394 flags the same balance-derived rate outside a test directory" "$(dfc 394)" "$df_out" "Balance-derived exchange rate"
rm -rf "$df_in" "$df_out"

# ---------------------------------------------------------------------------
# Static guards: findings are locations only, and the scripts stay portable to
# macOS bash 3.2 and BSD grep as well as GNU on Ubuntu.
# ---------------------------------------------------------------------------
bypassing=0
for n in $DF_IDS; do
  # Every WARN or FAIL record must build its findings argument through the location-only formatter.
  if [[ "$(grep -cE 'record "(WARN|FAIL)"' "$(dfc $n)" | tr -d ' ')" -lt 1 ]]; then
    bypassing=$((bypassing + 1)); echo "    P-$n has no WARN record at all"
  fi
  # The parse-failure WARN has no findings argument at all; it is matched whole so nothing else can hide behind it.
  if grep -E 'record "(WARN|FAIL)"' "$(dfc $n)" \
      | grep -vE 'record "WARN" "P-[0-9]+ [^"]+" "A file could not be parsed [(]awk failed[)]; findings above may be incomplete"$' \
      | grep -qvF '| _pq_show)"'; then
    bypassing=$((bypassing + 1)); echo "    P-$n has a findings argument that bypasses _pq_show"
  fi
done
assert "every findings argument goes through the location-only formatter" "$bypassing" "0"

for n in $DF_IDS; do
  assert "P-$n uses none of eval, grep -P, sed -i, mapfile, associative arrays, case-conversion expansions or \\b" \
    "$(sed -n '/^PRESTON_META$/,$p' "$(dfc $n)" | grep -cE '(^|[^A-Za-z_])eval[[:space:]]|grep[[:space:]]+-[A-Za-z]*P|sed[[:space:]]+-i|mapfile|readarray|declare[[:space:]]+-A|\$\{[A-Za-z_]+(\^\^|,,)|\\b' | tr -d ' ')" "0"
  assert "P-$n is a bash script that starts with the standard shebang" "$(head -1 "$(dfc $n)")" "#!/bin/bash"
  assert "P-$n is executable" "$([[ -x "$(dfc $n)" ]] && echo yes || echo no)" "yes"
done

# ---------------------------------------------------------------------------
# Findings must not carry scanned text. A matched line can hold a credential,
# so findings are bare file:line locations. Per check, a unique marker is
# appended to every line that check flags in a copy of the bad tree, and no
# check's output may then contain it.
# ---------------------------------------------------------------------------
df_plant() {
  local n="$1" tree="$2" marker="$3" loc f ln
  while IFS= read -r loc; do
    [[ -n "$loc" ]] || continue
    # Only the first two fields are a location; anything after them is text a broken check would have leaked.
    f="${loc%%:*}"; ln="${loc#*:}"; ln="${ln%%:*}"
    [[ -n "$f" && "$ln" =~ ^[0-9]+$ ]] || continue
    awk -v n="$ln" -v m="$marker" 'NR == n { print $0 " " m; next } { print }' "$f" > "$f.plant" && cat "$f.plant" > "$f" && rm -f "$f.plant"
  done <<< "$(df_full "$(dfc "$n")" "$tree" | sed -n 's/^LOC://p')"
}

for n in $DF_IDS; do
  df_marker="fixture-leakmark-p$n-9d41c7e2"
  df_copy=$(mktemp -d)
  cp -R "$DF_BAD"/. "$df_copy/"
  df_plant "$n" "$df_copy" "$df_marker"
  planted=$(grep -rF "$df_marker" "$df_copy" | wc -l | tr -d ' ')
  assert_true "P-$n: the marker was planted on at least one flagged line" "$([[ "$planted" -ge 1 ]] && echo true || echo false)"
  leak_out=""
  for m in $DF_IDS; do
    leak_out="$leak_out$(df_full "$(dfc $m)" "$df_copy")"$'\n'
  done
  assert "P-$n: no check echoes text planted on a line P-$n flagged" \
    "$([[ "$leak_out" == *"$df_marker"* ]] && echo leaked || echo clean)" "clean"
  own_out="$(df_full "$(dfc $n)" "$df_copy")"
  assert "P-$n: the planted lines are still flagged and still reported" \
    "$([[ "$own_out" == *REC:WARN* && "$own_out" == *LOC:* ]] && echo yes || echo no)" "yes"
  rm -rf "$df_copy"
done

# Findings are bare locations: a path and a line number, no source text, on every bad-tree finding.
for n in $DF_IDS; do
  assert "P-$n: every finding line is path:line and nothing else" \
    "$(df_full "$(dfc $n)" "$DF_BAD" | sed -n 's/^LOC://p' | grep -v '^$' | grep -cvE '^[^:]+:[0-9]+$' | tr -d ' ')" "0"
done
assert "P-392 names its findings as locations, not as source" \
  "$([[ "$(df_full "$(dfc 392)" "$DF_BAD")" == *_mint\(* || "$(df_full "$(dfc 392)" "$DF_BAD")" == *ECDSA* ]] && echo text || echo none)" "none"

# ---------------------------------------------------------------------------
# A parser that fails is a WARN, never a clean PASS or a silent SKIP, and a
# reader that exits early cannot flip a result. Both only show under the
# runner's own options (set -uo pipefail), so these tests run the checks that way.
# ---------------------------------------------------------------------------
df_run_strict() {
  local check="$1" fixture="$2"; shift 2
  env "$@" _HARNESS_FIXTURE="$fixture" _HARNESS_CHECK="$check" "${BASH:-bash}" --noprofile --norc <<'DFSTRICT' 2>/dev/null | grep '^REC:' || true
set -uo pipefail
unset -f grep 2>/dev/null || true
record() { printf 'REC:%s | %s | %s\n' "$1" "$2" "$3"; return 0; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
DFSTRICT
}

df_shim=$(mktemp -d)
df_real_awk="$(command -v awk)"
cat > "$df_shim/awk" <<'DFSHIM'
#!/bin/bash
# Behaves like a broken parser. With DF_FAIL_ON set it fails only when its arguments contain that text.
if [[ -z "${DF_FAIL_ON:-}" || "$*" == *"$DF_FAIL_ON"* ]]; then echo "awk: simulated parse failure" >&2; exit 2; fi
exec "$DF_REAL_AWK" "$@"
DFSHIM
chmod +x "$df_shim/awk"

df_title() {
  case "$1" in
    391) echo "P-391 Bridge verifier quorum" ;;
    392) echo "P-392 Mint amount trust" ;;
    393) echo "P-393 Ambiguous message construction" ;;
    394) echo "P-394 Lending fork valuation" ;;
  esac
}
df_parse_warn() { printf 'REC:WARN | %s | A file could not be parsed (awk failed); findings above may be incomplete' "$1"; }

for n in $DF_IDS; do
  for tree in bad clean; do
    dir="$DF_BAD"; [[ "$tree" == "clean" ]] && dir="$DF_CLEAN"
    plain="$(df_full "$(dfc $n)" "$dir" | grep '^REC:')"
    strict="$(df_run_strict "$(dfc $n)" "$dir")"
    assert "P-$n gives the same records under set -o pipefail on the $tree tree" "$strict" "$plain"
  done
done

for n in $DF_IDS; do
  for tree in bad clean; do
    dir="$DF_BAD"; [[ "$tree" == "clean" ]] && dir="$DF_CLEAN"
    out="$(df_run_strict "$(dfc $n)" "$dir" PATH="$df_shim:$PATH" DF_REAL_AWK="$df_real_awk")"
    assert_contains "P-$n warns that it could not parse when awk fails everywhere ($tree tree)" "$out" "$(df_parse_warn "$(df_title "$n")")"
    assert "P-$n never reports a SKIP when awk fails everywhere ($tree tree)" \
      "$(printf '%s\n' "$out" | grep -c '^REC:SKIP')" "0"
  done
done

# One failing awk program at a time: each site that can fail must say so, not quietly return nothing.
df_site() {
  local n="$1" fail_on="$2" tree="$3" desc="$4" dir out
  dir="$DF_BAD"; [[ "$tree" == "clean" ]] && dir="$DF_CLEAN"
  out="$(df_run_strict "$(dfc $n)" "$dir" PATH="$df_shim:$PATH" DF_REAL_AWK="$df_real_awk" DF_FAIL_ON="$fail_on")"
  assert_contains "P-$n warns when $desc fails ($tree tree)" "$out" "$(df_parse_warn "$(df_title "$n")")"
}
df_site 391 'function finish'      bad   "the one-element array scan"
df_site 391 'function finish'      clean "the one-element array scan"
df_site 391 'split(r, a'           bad   "the testnet path filter"
df_site 391 'ENVIRON["F"]'         bad   "the per-file gate"
df_site 392 'function judge'       bad   "the mint function scan"
df_site 392 'function judge'       clean "the mint function scan"
df_site 394 'name_re'              bad   "the permissionless-update scan"
df_site 394 'function finish'      bad   "the collateral stanza pairing"
df_site 394 'function finish'      clean "the collateral stanza pairing"

# Without a scratch file there is nowhere to record a failure, so the check says it cannot vouch for itself.
for n in 391 392 394; do
  out="$(df_run_strict "$(dfc $n)" "$DF_CLEAN" TMPDIR=/nonexistent-preston-dir)"
  assert_contains "P-$n warns instead of passing silently when no scratch file can be created" "$out" "$(df_parse_warn "$(df_title "$n")")"
done

# The scratch file does not outlive the check.
for n in 391 392 394; do
  df_td=$(mktemp -d)
  df_run_strict "$(dfc $n)" "$DF_BAD" TMPDIR="$df_td" >/dev/null
  assert "P-$n leaves no scratch file behind" "$(ls -A "$df_td" | wc -l | tr -d ' ')" "0"
  rm -rf "$df_td"
done

# P-393: a file larger than a pipe buffer whose frame keyword sits at the top. The reader that
# looks for the keyword exits at once; the writer must not be able to turn that into "not framed".
df_big=$(mktemp -d)
{
  printf 'package relayer\n'
  printf 'var framed = lengthPrefix(a)\n'
  printf 'func build(a, b []byte) []byte { return bytes.Join([][]byte{a, b}, nil) }\n'
  printf 'func digest(m []byte) [32]byte { return sha256.Sum256(m) }\n'
  "$df_real_awk" 'BEGIN { for (i = 0; i < 6000; i++) printf "var filler%d = %d // padding that pushes the file past a pipe buffer\n", i, i }'
} > "$df_big/message.go"
assert_true "the P-393 pipe fixture is larger than a pipe buffer" "$([[ "$(wc -c < "$df_big/message.go" | tr -d ' ')" -gt 262144 ]] && echo true || echo false)"
big_out="$(df_run_strict "$(dfc 393)" "$df_big")"
assert_contains "P-393 reports a framed file as framed even when it is larger than a pipe buffer" "$big_out" "REC:PASS | $(df_title 393) |"
assert "P-393 raises no WARN for it" "$(printf '%s\n' "$big_out" | grep -c '^REC:WARN')" "0"
rm -rf "$df_big" "$df_shim"
