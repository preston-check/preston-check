# shellcheck shell=bash
###############################################################################
# tests/lib/test_custody_signing_checks.sh — Behavioural tests for the custody
# signing-chain family (P-379..P-390, P-395), built from the 2026 Binance
# incident and the other 2026 custody compromises.
#
# Relies on assert_warns/assert_passes/assert_fails/assert_skips and
# run_check_output from _check_harness.sh (loaded first).
#
# Fixture trees under testdata/ (not tests/, which the checks exclude):
#   cust-bad    every check has something to find
#   cust-clean  the migrated counterpart, plus look-alikes that cause false
#               positives (an HTTP Authorization header, isEOAAddress, a browser
#               dApp's personal_sign, a comment mentioning tx.origin) and a tests/
#               directory using every flagged pattern on purpose
#   cust-empty  nothing about custody at all
###############################################################################

echo "--- Custody signing-chain check tests ---"

source "$ROOT/lib/check_metadata.sh"

CHECKS="$ROOT/checks"
CU_BAD="$ROOT/testdata/cust-bad"
CU_CLEAN="$ROOT/testdata/cust-clean"
CU_EMPTY="$ROOT/testdata/cust-empty"
CU_IDS="379 380 381 382 383 384 385 386 387 388 389 390 395"

cu() { ls "$CHECKS"/"$1"-*.sh | head -1; }

# No WARN and no FAIL: the false-positive guard.
assert_cu_quiet() {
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

# ---------------------------------------------------------------------------
# Structure
# ---------------------------------------------------------------------------
ref_body=$(sed -n '/# --- pqc-common:begin/,/# --- pqc-common:end/p' "$CHECKS"/361-*.sh | sed '1d;$d' | cksum)
for n in $CU_IDS; do
  body=$(sed -n '/# --- scan-common:begin/,/# --- scan-common:end/p' "$(cu $n)" | sed '1d;$d' | cksum)
  assert "P-$n helper block is byte-identical to the post-quantum family's" "$body" "$ref_body"

  parse_check_metadata "$(cu $n)"
  assert "P-$n id matches its filename"      "$META_ID" "P-$n"
  assert "P-$n is tagged incident-2026"      "$([[ ",$META_TAGS," == *,incident-2026,* ]] && echo yes || echo no)" "yes"
  assert "P-$n is tagged custody-signing"    "$([[ ",$META_TAGS," == *,custody-signing,* ]] && echo yes || echo no)" "yes"
  assert "P-$n is a core static-grep check"  "$META_RUNTIME_CLASS" "static-grep"
  assert "P-$n carries an origin"            "$([[ -n "$META_ORIGIN" ]] && echo yes || echo no)" "yes"
done
for n in 381 395; do
  parse_check_metadata "$(cu $n)"
  assert "P-$n is a documentation-evidence check" "$META_EVIDENCE_REQUIRED" "true"
done

# ---------------------------------------------------------------------------
# Bad tree: every step of the chain is found
# ---------------------------------------------------------------------------
assert_warns "P-379 bad: EIP-7702 authorization signed with no delegate allowlist" "$(cu 379)" "$CU_BAD" "EIP-7702 delegation policy"
assert_warns "P-380 bad: tx.origin, extcodesize, code.length and isContract guards"  "$(cu 380)" "$CU_BAD" "On-chain EOA guards"
assert_warns "P-380 bad: eth_getCode === '0x' used as an EOA test"                   "$(cu 380)" "$CU_BAD" "Off-chain EOA checks"
assert_warns "P-381 bad: no alert when a treasury address gains code"                "$(cu 381)" "$CU_BAD" "Delegation monitoring"
assert_warns "P-381 bad: no documented way to revoke a delegation"                   "$(cu 381)" "$CU_BAD" "Delegation revocation procedure"
assert_warns "P-382 bad: server signs a digest taken from the request"               "$(cu 382)" "$CU_BAD" "Signing service raw-sign surface"
assert_warns "P-383 bad: signing decision reads req.body.riskApproved"               "$(cu 383)" "$CU_BAD" "Signing decision inputs"
assert_warns "P-384 bad: one KMS key behind six chains"                              "$(cu 384)" "$CU_BAD" "Signing blast radius"
assert_warns "P-385 bad: static kubeconfig deploys into the signer"                  "$(cu 385)" "$CU_BAD" "Static deploy credentials"
assert_warns "P-385 bad: signer deploy with no approval gate"                        "$(cu 385)" "$CU_BAD" "Deploy approval gate"
assert_warns "P-386 bad: wallet private key handed to an MCP server"                 "$(cu 386)" "$CU_BAD" "Credentials passed to agents"
assert_warns "P-386 bad: deploy tool with no approval step"                          "$(cu 386)" "$CU_BAD" "Agent tools without approval"
assert_warns "P-386 bad: agent permissions bypassed"                                 "$(cu 386)" "$CU_BAD" "Agent auto-approval"
assert_warns "P-387 bad: durable nonce with no expiry"                               "$(cu 387)" "$CU_BAD" "Pre-signed and durable-nonce"
assert_fails "P-388 bad: nonce taken from the clock"                                 "$(cu 388)" "$CU_BAD" "Clock-derived seeds and nonces"
assert_warns "P-388 bad: weak RNG beside a CSPRNG in key generation"                 "$(cu 388)" "$CU_BAD" "Weak RNG beside a CSPRNG"
assert_warns "P-389 bad: MPC signing retried with no abort handling"                 "$(cu 389)" "$CU_BAD" "MPC retry after abort"
assert_warns "P-390 bad: two owner keys of one quorum in one file"                   "$(cu 390)" "$CU_BAD" "Quorum key co-location"
assert_warns "P-395 bad: no documented endpoint isolation"                           "$(cu 395)" "$CU_BAD" "Endpoint isolation controls"
assert_warns "P-395 bad: no untrusted-code policy"                                   "$(cu 395)" "$CU_BAD" "Untrusted-code policy"

# ---------------------------------------------------------------------------
# Clean tree: passes where a PASS path exists, and is quiet everywhere
# ---------------------------------------------------------------------------
assert_passes "P-379 clean: a delegate allowlist guards the authorization"  "$(cu 379)" "$CU_CLEAN" "EIP-7702 delegation policy"
assert_passes "P-380 clean: owner check, designator-aware code check"       "$(cu 380)" "$CU_CLEAN" "EOA-only assumptions"
assert_passes "P-381 clean: monitoring present"                             "$(cu 381)" "$CU_CLEAN" "Delegation monitoring"
assert_passes "P-381 clean: revocation runbook present"                     "$(cu 381)" "$CU_CLEAN" "Delegation revocation procedure"
assert_passes "P-382 clean: policy evaluated before signing"                "$(cu 382)" "$CU_CLEAN" "Signing service raw-sign surface"
assert_passes "P-383 clean: the decision comes from a server-side store"    "$(cu 383)" "$CU_CLEAN" "Signing decision inputs"
assert_passes "P-384 clean: separate key per chain"                         "$(cu 384)" "$CU_CLEAN" "Signing blast radius"
assert_passes "P-385 clean: OIDC federation, no static credential"          "$(cu 385)" "$CU_CLEAN" "Static deploy credentials"
assert_passes "P-385 clean: environment-protected deploy"                   "$(cu 385)" "$CU_CLEAN" "Deploy approval gate"
assert_passes "P-386 clean: no secrets in agent config, tools gated"        "$(cu 386)" "$CU_CLEAN" "AI agent credentials"
assert_passes "P-387 clean: durable nonce with an expiry"                   "$(cu 387)" "$CU_CLEAN" "Pre-signed and durable-nonce"
assert_passes "P-388 clean: no clock-derived seed"                          "$(cu 388)" "$CU_CLEAN" "Clock-derived seeds and nonces"
assert_passes "P-388 clean: CSPRNG only, jitter RNG elsewhere is ignored"   "$(cu 388)" "$CU_CLEAN" "Weak RNG beside a CSPRNG"
assert_passes "P-389 clean: abort handled before any retry"                 "$(cu 389)" "$CU_CLEAN" "MPC retry after abort"
assert_passes "P-390 clean: one owner key per file, the other in an HSM"    "$(cu 390)" "$CU_CLEAN" "Quorum key co-location"
assert_passes "P-395 clean: endpoint isolation documented"                  "$(cu 395)" "$CU_CLEAN" "Endpoint isolation controls"
assert_passes "P-395 clean: untrusted-code policy documented"               "$(cu 395)" "$CU_CLEAN" "Untrusted-code policy"

# The false-positive guard: nothing on the clean tree may warn or fail. It holds an HTTP
# Authorization header, isEOAAddress, a browser personal_sign, comments naming tx.origin, and a
# tests/ directory that uses every flagged pattern on purpose.
for n in $CU_IDS; do
  assert_cu_quiet "P-$n clean tree raises no WARN or FAIL" "$(cu $n)" "$CU_CLEAN"
done

# ---------------------------------------------------------------------------
# Empty tree: nothing about custody means nothing to report
# ---------------------------------------------------------------------------
for n in $CU_IDS; do
  assert_skips   "P-$n empty tree: not applicable" "$(cu $n)" "$CU_EMPTY"
  assert_cu_quiet "P-$n empty tree raises no WARN or FAIL" "$(cu $n)" "$CU_EMPTY"
done

# ---------------------------------------------------------------------------
# A fixture the repository ignores would pass here and fail in CI
# ---------------------------------------------------------------------------
untracked=$(cd "$ROOT" && find testdata/cust-bad testdata/cust-clean testdata/cust-empty -type f | while IFS= read -r f; do
  git ls-files --error-unmatch "$f" >/dev/null 2>&1 || echo "$f"
done)
if (cd "$ROOT" && git rev-parse --is-inside-work-tree >/dev/null 2>&1); then
  assert "every custody fixture is tracked (none hidden by .gitignore)" "$([[ -z "$untracked" ]] && echo yes || echo "no: $untracked")" "yes"
fi

# ---------------------------------------------------------------------------
# Findings are locations only, and no scanned text can reach any output
# ---------------------------------------------------------------------------
bypassing=0
for n in $CU_IDS; do
  if grep -E 'record "(WARN|FAIL)".*\$\(printf' "$(cu $n)" | grep -qv '_pq_show'; then
    bypassing=$((bypassing + 1)); echo "    P-$n has a findings argument that bypasses _pq_show"
  fi
done
assert "every findings argument goes through the location-only formatter" "$bypassing" "0"

leak_tree=$(mktemp -d)
cp -R "$CU_BAD"/. "$leak_tree"/
while IFS= read -r f; do
  awk '{print $0 " MARKER_CUST_LEAK_9c1e"}' "$f" > "$f.marked" && mv "$f.marked" "$f"
done < <(find "$leak_tree" -type f ! -name 'UTC--*')
leak_out=""; findings=0
for n in $CU_IDS; do
  out=$(_HARNESS_FIXTURE="$leak_tree" _HARNESS_CHECK="$(cu $n)" bash --noprofile --norc <<'LEAK' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf '%s | %s | %s | %s\n' "$1" "$2" "$3" "${4:-}"; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
LEAK
)
  leak_out="$leak_out$out"$'\n'
done
findings=$(printf '%s\n' "$leak_out" | grep -cE '^(WARN|FAIL) \|' || true)
assert "a marker on every flagged line never reaches any check's output" \
  "$([[ "$leak_out" == *MARKER_CUST_LEAK* ]] && echo leaked || echo clean)" "clean"
assert "the marked tree still produces findings (the marker sat on flagged lines)" \
  "$([[ "$findings" -ge 15 ]] && echo yes || echo "no: $findings")" "yes"
rm -rf "$leak_tree"

# Findings are bare locations.
loc_out=$(_HARNESS_FIXTURE="$CU_BAD" _HARNESS_CHECK="$(cu 382)" bash --noprofile --norc <<'LOC' 2>/dev/null | sed -n 's/^FINDING://p'
unset -f grep 2>/dev/null || true
record() { [[ -n "${4:-}" ]] && printf '%s\n' "$4" | sed 's/^/FINDING:/'; return 0; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
LOC
)
assert "every finding line is path:line and nothing else" \
  "$(printf '%s\n' "$loc_out" | grep -v '^$' | grep -cvE '^[^:]+:[0-9]+$' | tr -d ' ')" "0"

# ---------------------------------------------------------------------------
# A scanned file's NAME is attacker-controlled. The scanner runs on untrusted repositories in CI, and an
# automated review found two checks building a sed program from a path: a file called x|e;cmd;|.yaml would
# end the replacement and make GNU sed run `cmd` through the s///e flag. No new check may interpolate a
# variable into a sed or awk program (static), and hostile file names must neither run anything nor
# lose the finding (dynamic).
# ---------------------------------------------------------------------------
CU_INTERP_RE='sed( -[A-Za-z]+)* "[^"]*\$[{(A-Za-z_]|awk( -[A-Za-z]+)* "[^"]*\$[{(A-Za-z_]'
# Sanctioned variable programs: _SC_AWK (CI checks, assigned only by a quoted heredoc read) and AWK_* (fintech
# checks, assigned only from a single-quoted literal). Both are text written in the check's own source, so no
# scanned name can reach them. Everything else interpolated into a sed or awk program is caught.
cu_prog_only() { grep -vE 'awk "\$(_SC_AWK|AWK_[A-Z_]+)"'; }
cu_prog_assign=$(grep -nE '(^|[^A-Za-z_])_SC_AWK=' "$CHECKS"/56[0-9]-*.sh 2>/dev/null || true)
assert "_SC_AWK is never assigned directly (only by a quoted heredoc read)" "${cu_prog_assign:-none}" "none"
cu_prog_read=$(grep -c "read -r -d '' _SC_AWK <<'AWK'" "$CHECKS"/560-*.sh "$CHECKS"/561-*.sh "$CHECKS"/562-*.sh "$CHECKS"/566-*.sh | grep -vc ':1$' || true)
assert "every check using _SC_AWK assigns it from exactly one quoted heredoc" "$cu_prog_read" "0"
cu_awk_assign=$(grep -nE "(^|[^A-Za-z_])AWK_[A-Z_]+=" "$CHECKS"/5[68][0-9]-*.sh 2>/dev/null | grep -vE "AWK_[A-Z_]+='" || true)
assert "every AWK_* program variable is a single-quoted literal (nothing interpolated)" "${cu_awk_assign:-none}" "none"
# _fin_awk reads its program as a positional parameter, which the regex above cannot see: pin the call sites.
cu_fin_calls=$(grep -hE "(^|[^A-Za-z_])_fin_awk [a-z_]+ " "$CHECKS"/58[0-9]-*.sh 2>/dev/null | grep -vE '_fin_awk [a-z_]+ "\$[a-z_]+" "\$AWK_[A-Z_]+"' | grep -vE '^[[:space:]]*_fin_awk\(\)' || true)
assert "every _fin_awk call passes an AWK_* variable as its program" "${cu_fin_calls:-none}" "none"
# The guard itself must discriminate: the sanctioned forms pass, any other variable program is caught.
cu_probe=$(printf '%s\n' 'x awk "$_SC_AWK" y' 'x awk "$AWK_NP" y' 'sed "s/$path/x/" f' 'awk "$prog" f' 'awk -F "${x}" f' 'awk "$AWK_NP$extra" f' | grep -nE "$CU_INTERP_RE" | cu_prog_only | wc -l | tr -d ' ')
assert "the sed/awk interpolation guard flags other variables and allows only the sanctioned programs" "$cu_probe" "4"
interp=$(grep -n -E "$CU_INTERP_RE" \
  "$CHECKS"/36[1-9]-*.sh "$CHECKS"/37[0-8]-*.sh "$CHECKS"/379-*.sh "$CHECKS"/38[0-9]-*.sh "$CHECKS"/39[0-9]-*.sh \
  "$CHECKS"/56[0-9]-*.sh "$CHECKS"/58[0-9]-*.sh 2>/dev/null | cu_prog_only || true)
assert "no new check interpolates a variable into a sed or awk program" "${interp:-none}" "none"

hostile=$(mktemp -d)
owned="$hostile/OWNED_BY_FILENAME"
cp "$CU_BAD/config/signing.yaml" "$hostile/weird|e;touch OWNED_BY_FILENAME;#|.yaml"
cp "$CU_BAD/deploy/signers.yaml" "$hostile/own|e;touch OWNED_BY_FILENAME;#|.yaml"
assert "the hostile fixtures exist (a failed copy would make the test pass vacuously)" \
  "$(ls "$hostile" | wc -l | tr -d ' ')" "2"
h_out=""
for n in 384 390; do
  h_out="$h_out$(_HARNESS_FIXTURE="$hostile" _HARNESS_CHECK="$(cu $n)" bash --noprofile --norc <<'HOSTILE' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf '%s | %s | %s | %s\n' "$1" "$2" "$3" "${4:-}"; }
SOURCE_DIR="$_HARNESS_FIXTURE"
cd "$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
HOSTILE
)"$'\n'
done
assert "a hostile file name runs nothing" "$([[ -e "$owned" ]] && echo EXECUTED || echo safe)" "safe"
assert "P-384 still reports the finding for a file with sed metacharacters in its name" \
  "$([[ "$h_out" == *"WARN | P-384"* ]] && echo yes || echo no)" "yes"
assert "P-390 still reports the finding for a file with sed metacharacters in its name" \
  "$([[ "$h_out" == *"WARN | P-390"* ]] && echo yes || echo no)" "yes"
rm -rf "$hostile"

# ---------------------------------------------------------------------------
# Run mode: the family is selectable by tag
# ---------------------------------------------------------------------------
cu_cli() {
  (cd "$1" && shift && PRESTON_TELEMETRY=off bash "$ROOT/preston-check.sh" "$@" 2>&1) \
    | tr -d '\033' | tr '\r' '\n' | sed 's/\[[0-9;]*[mK]//g'
}
expected_for_tag() {
  local tag="$1" n count=0
  for n in $CU_IDS; do
    parse_check_metadata "$(cu $n)"
    [[ ",$META_TAGS," == *",$tag,"* ]] && count=$((count + 1))
  done
  echo "$count"
}
reported_for_tag() {
  cu_cli "$CU_BAD" --tag "$1" --airgap --ci-soft \
    | grep -E '^\[ *(PASS|WARN|FAIL|SKIP)\]' | grep -oE 'P-3(79|8[0-9]|9[0-9]) ' | sort -u | wc -l | tr -d ' '
}
assert "--tag binance-2026 runs exactly the checks tagged for the incident" \
  "$(reported_for_tag binance-2026)" "$(expected_for_tag binance-2026)"
assert "--tag custody-signing runs the whole family" \
  "$(reported_for_tag custody-signing)" "$(expected_for_tag custody-signing)"
