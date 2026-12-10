# shellcheck shell=bash
###############################################################################
# tests/lib/test_fintech_incident_checks.sh — Behavioural tests for the fintech,
# cloud and API incident family, P-580..P-588
#
# Relies on assert, assert_true, assert_contains (run-tests.sh) and
# assert_warns/assert_passes/assert_fails/assert_skips/run_check_output
# (_check_harness.sh, loaded first). Modelled on test_pqc_checks.sh.
#
# Three fixture trees under testdata/ (not tests/, which the checks exclude):
#   fin-bad    every check has something to find, and each check has one flagged
#              line that carries a FINMARK5nn marker string
#   fin-clean  the handled counterpart plus the look-alikes that cause false
#              positives in this domain, and a tests/ directory that uses every
#              flagged pattern on purpose (it must be excluded)
#   fin-empty  prose only
###############################################################################

echo "--- Fintech, cloud and API incident check tests ---"

source "$ROOT/lib/check_metadata.sh"

FI_CHECKS="$ROOT/checks"
FI_BAD="$ROOT/testdata/fin-bad"
FI_CLEAN="$ROOT/testdata/fin-clean"
FI_EMPTY="$ROOT/testdata/fin-empty"

FI_IDS="580 581 582 583 584 585 586 587 588"

fin() { ls "$FI_CHECKS"/"$1"-*.sh | head -1; }

# assert_fin_quiet <description> <check_file> <fixture_dir>
# No WARN and no FAIL: the false-positive guard.
assert_fin_quiet() {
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

# fin_records <check_file> <fixture_dir>
# Runs a check with a record() that prints status, label and every findings line.
fin_records() {
  _HARNESS_FIXTURE="$2" _HARNESS_CHECK="$1" bash --noprofile --norc <<'FINREC' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf 'REC|%s|%s|%s\n' "$1" "$2" "$3"; [[ -n "${4:-}" ]] && printf '%s\n' "$4" | sed 's/^/FINDING:/'; return 0; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
FINREC
}

# ---------------------------------------------------------------------------
# Structure: the shared helper block is byte-identical in every check and to
# the body of the post-quantum family's block, and the metadata contract holds.
# ---------------------------------------------------------------------------
FI_REF_SUM=$(sed -n '/# --- pqc-common:begin/,/# --- pqc-common:end/p' "$FI_CHECKS/361-pq-key-exchange-readiness.sh" | sed '1d;$d' | cksum)
assert_true "the reference helper body from P-361 is non-empty" \
  "$([[ -n "$(sed -n '/# --- pqc-common:begin/,/# --- pqc-common:end/p' "$FI_CHECKS/361-pq-key-exchange-readiness.sh" | sed '1d;$d')" ]] && echo true || echo false)"

for n in $FI_IDS; do
  f="$(fin $n)"
  sum=$(sed -n '/# --- scan-common:begin/,/# --- scan-common:end/p' "$f" | sed '1d;$d' | cksum)
  assert "P-$n shared helper body is identical to P-361's" "$sum" "$FI_REF_SUM"
  assert "P-$n carries the begin marker line exactly once" \
    "$(grep -cx '# --- scan-common:begin (byte-identical in every incident-family check; the family test enforces it)' "$f")" "1"
  assert "P-$n carries the end marker line exactly once" \
    "$(grep -cx '# --- scan-common:end' "$f")" "1"
done

for n in $FI_IDS; do
  f="$(fin $n)"
  parse_check_metadata "$f"
  assert "P-$n id matches its filename"          "$META_ID" "P-$n"
  assert "P-$n is tagged incident-2026"          "$([[ ",$META_TAGS," == *,incident-2026,* ]] && echo yes || echo no)" "yes"
  assert "P-$n is tagged fintech-cloud-api"      "$([[ ",$META_TAGS," == *,fintech-cloud-api,* ]] && echo yes || echo no)" "yes"
  assert "P-$n is a free static-grep check"      "$META_MIN_TIER/$META_RUNTIME_CLASS" "free/static-grep"
  assert "P-$n applies to any language"          "$META_LANGUAGES" "any"
  assert "P-$n is version 1.0.0 added in 1.9.0"  "$META_VERSION/$META_ADDED_IN" "1.0.0/1.9.0"
  assert "P-$n declares framework controls"      "$([[ -n "$META_FRAMEWORKS" && "$META_FRAMEWORKS" == *:* ]] && echo yes || echo no)" "yes"
  assert "P-$n declares a CWE"                   "$([[ -n "$META_CWE" ]] && echo yes || echo no)" "yes"
  assert "P-$n origin says reported or claimed"  "$(printf '%s' "$META_ORIGIN" | grep -qiE 'reported|claim' && echo yes || echo no)" "yes"
  assert "P-$n has a false-positive rate"        "$([[ "$META_FALSE_POSITIVE_RATE" == high || "$META_FALSE_POSITIVE_RATE" == medium || "$META_FALSE_POSITIVE_RATE" == low ]] && echo yes || echo no)" "yes"
done
parse_check_metadata "$(fin 586)"
assert "P-586 declares a high false-positive rate" "$META_FALSE_POSITIVE_RATE" "high"
parse_check_metadata "$(fin 583)"
assert "P-583 maps PCI DSS 6.4.3 and 11.6.1" \
  "$([[ "$META_FRAMEWORKS" == *PCI-DSS:4.0:6.4.3* && "$META_FRAMEWORKS" == *PCI-DSS:4.0:11.6.1* ]] && echo yes || echo no)" "yes"

# Portability: the constructs bash 3.2 and BSD grep do not have.
for n in $FI_IDS; do
  f="$(fin $n)"
  bad=$(grep -nE 'grep[^|]* -[A-Za-z]*P|declare -A|mapfile|readarray|\$\{[A-Za-z_]+\^\^|\$\{[A-Za-z_]+,,|sed -i|(^|[^A-Za-z0-9_-])eval[[:space:]]' "$f" | grep -v '^[0-9]*:[[:space:]]*#' || true)
  assert "P-$n uses no grep -P, associative arrays, mapfile, case expansion, sed -i or eval" "$bad" ""
  assert "P-$n has no \\b word boundary in a pattern" "$(grep -c '\\b' "$f" | tr -d ' ')" "0"
done

# ---------------------------------------------------------------------------
# Bad tree: every check finds something, at the expected status.
# ---------------------------------------------------------------------------
assert_warns "P-580 bad: root or wildcard trust with no Condition"       "$(fin 580)" "$FI_BAD" "Cross-account role trust"
assert_warns "P-580 bad: Entra password with no end date, Mail.ReadWrite" "$(fin 580)" "$FI_BAD" "Entra ID credentials and permissions"
assert_warns "P-580 bad: GCP owner to an external account and allUsers"  "$(fin 580)" "$FI_BAD" "GCP owner and editor bindings"

assert_warns "P-581 bad: data key column beside an encrypted column"     "$(fin 581)" "$FI_BAD" "Keys stored beside ciphertext"
assert_warns "P-581 bad: key file in the directory of a dump"            "$(fin 581)" "$FI_BAD" "Key file beside encrypted data"
assert_warns "P-581 bad: secrets in Lambda environment variables"        "$(fin 581)" "$FI_BAD" "Secrets in function environments"

assert_fails "P-582 bad: empty default secret in a verifying file"       "$(fin 582)" "$FI_BAD" "Webhook secret default"
assert_warns "P-582 bad: verification only when the header is present"   "$(fin 582)" "$FI_BAD" "Signature check skipped without header"
assert_warns "P-582 bad: unknown algorithm accepted"                     "$(fin 582)" "$FI_BAD" "Algorithm fallback accepts"
assert_warns "P-582 bad: paid status trusted from the payload"           "$(fin 582)" "$FI_BAD" "Payload trusted without re-fetch"

assert_warns "P-583 bad: third-party script with no integrity attribute" "$(fin 583)" "$FI_BAD" "Third-party scripts without SRI"
assert_warns "P-583 bad: unsafe-inline, unsafe-eval and wildcard connect" "$(fin 583)" "$FI_BAD" "Permissive CSP"

assert_warns "P-584 bad: staging peered with and referencing production" "$(fin 584)" "$FI_BAD" "Non-prod bridged to prod"
assert_warns "P-584 bad: staging config points at production endpoints"  "$(fin 584)" "$FI_BAD" "Non-prod uses prod endpoints"
assert_warns "P-584 bad: staging security group open to 0.0.0.0/0"       "$(fin 584)" "$FI_BAD" "Non-prod exposed to the internet"

assert_warns "P-585 bad: payout and Pix handlers behind an API key only" "$(fin 585)" "$FI_BAD" "Payment initiation auth"

assert_warns "P-586 bad: wildcard scope and api with offline_access"     "$(fin 586)" "$FI_BAD" "Broad OAuth scopes"
assert_warns "P-586 bad: refresh token column with no expiry"            "$(fin 586)" "$FI_BAD" "Refresh tokens without expiry"
assert_warns "P-586 bad: token in a log line and in a query string"      "$(fin 586)" "$FI_BAD" "OAuth tokens in logs or URLs"
assert_warns "P-586 bad: live-looking credential beside a retired note"  "$(fin 586)" "$FI_BAD" "Retired integration credentials"

assert_warns "P-587 bad: mfa_required false, Guardian never, disabled"   "$(fin 587)" "$FI_BAD" "MFA off in IdP policy"
assert_warns "P-587 bad: SMS, push and plain MFA accepted for admins"    "$(fin 587)" "$FI_BAD" "Weak factors sufficient"
assert_warns "P-587 bad: no phishing-resistant authenticator anywhere"   "$(fin 587)" "$FI_BAD" "Phishing-resistant authenticator"

assert_warns "P-588 bad: card number, SSN and document path in logs"     "$(fin 588)" "$FI_BAD" "Payment data in log statements"
assert_warns "P-588 bad: request body and payload in logs"               "$(fin 588)" "$FI_BAD" "Request bodies in logs"
assert_warns "P-588 bad: DEBUG level in production configuration"        "$(fin 588)" "$FI_BAD" "Debug logging in production"

# ---------------------------------------------------------------------------
# Clean tree: the handled counterpart passes at every record...
# ---------------------------------------------------------------------------
assert_passes "P-580 clean: ExternalId, org id and own-project bindings"  "$(fin 580)" "$FI_CLEAN" "Cross-account role trust"
assert_passes "P-580 clean: short-lived Entra password, delegated scope"  "$(fin 580)" "$FI_CLEAN" "Entra ID credentials and permissions"
assert_passes "P-580 clean: group, interpolated and viewer bindings"      "$(fin 580)" "$FI_CLEAN" "GCP owner and editor bindings"
assert_passes "P-581 clean: envelope encryption with a KMS key id"        "$(fin 581)" "$FI_CLEAN" "Keys stored beside ciphertext"
assert_passes "P-581 clean: key and dump in different directories"        "$(fin 581)" "$FI_CLEAN" "Key file beside encrypted data"
assert_passes "P-581 clean: pointers and compose are not function secrets" "$(fin 581)" "$FI_CLEAN" "Secrets in function environments"
assert_passes "P-582 clean: no empty secret default"                      "$(fin 582)" "$FI_CLEAN" "Webhook secret default"
assert_passes "P-582 clean: missing signature is rejected"                "$(fin 582)" "$FI_CLEAN" "Signature check skipped without header"
assert_passes "P-582 clean: unknown algorithm raises"                     "$(fin 582)" "$FI_CLEAN" "Algorithm fallback accepts"
assert_passes "P-582 clean: payment re-fetched from the provider"         "$(fin 582)" "$FI_CLEAN" "Payload trusted without re-fetch"
assert_passes "P-583 clean: integrity attribute on the vendor script"     "$(fin 583)" "$FI_CLEAN" "Third-party scripts without SRI"
assert_passes "P-583 clean: strict script-src, unsafe-inline for styles"  "$(fin 583)" "$FI_CLEAN" "Permissive CSP"
assert_passes "P-583 clean: a CSP is defined"                             "$(fin 583)" "$FI_CLEAN" "CSP on payment pages"
assert_passes "P-584 clean: no link from staging to production"           "$(fin 584)" "$FI_CLEAN" "Non-prod bridged to prod"
assert_passes "P-584 clean: staging config points at staging"             "$(fin 584)" "$FI_CLEAN" "Non-prod uses prod endpoints"
assert_passes "P-584 clean: default route and egress are not ingress"     "$(fin 584)" "$FI_CLEAN" "Non-prod exposed to the internet"
assert_passes "P-585 clean: approval marker, session user, outbound key"  "$(fin 585)" "$FI_CLEAN" "Payment initiation auth"
assert_passes "P-586 clean: narrow scope"                                 "$(fin 586)" "$FI_CLEAN" "Broad OAuth scopes"
assert_passes "P-586 clean: refresh token with expiry and rotation"       "$(fin 586)" "$FI_CLEAN" "Refresh tokens without expiry"
assert_passes "P-586 clean: masked token and bearer header"               "$(fin 586)" "$FI_CLEAN" "OAuth tokens in logs or URLs"
assert_passes "P-586 clean: live credential comes from the environment"   "$(fin 586)" "$FI_CLEAN" "Retired integration credentials"
assert_passes "P-587 clean: MFA required, SMS not allowed"                "$(fin 587)" "$FI_CLEAN" "MFA off in IdP policy"
assert_passes "P-587 clean: no weak factor for privileged users"          "$(fin 587)" "$FI_CLEAN" "Weak factors sufficient"
assert_passes "P-587 clean: WebAuthn and FIDO2 strength present"          "$(fin 587)" "$FI_CLEAN" "Phishing-resistant authenticator"
assert_passes "P-588 clean: masked, redacted and last four"               "$(fin 588)" "$FI_CLEAN" "Payment data in log statements"
assert_passes "P-588 clean: lengths and redaction config"                 "$(fin 588)" "$FI_CLEAN" "Request bodies in logs"
assert_passes "P-588 clean: debug only outside production"                "$(fin 588)" "$FI_CLEAN" "Debug logging in production"

# ...and, for every check, raises nothing at all. The clean tree holds the
# look-alikes and a tests/ directory that uses every flagged pattern.
for n in $FI_IDS; do
  assert_fin_quiet "P-$n clean tree raises no WARN or FAIL" "$(fin $n)" "$FI_CLEAN"
done

# ---------------------------------------------------------------------------
# Empty tree: prose only means nothing to report.
# ---------------------------------------------------------------------------
assert_skips "P-580 empty tree: not applicable" "$(fin 580)" "$FI_EMPTY" "Cross-account role trust"
assert_skips "P-581 empty tree: not applicable" "$(fin 581)" "$FI_EMPTY" "Keys stored beside ciphertext"
assert_skips "P-582 empty tree: not applicable" "$(fin 582)" "$FI_EMPTY" "Webhook fail-open"
assert_skips "P-583 empty tree: not applicable" "$(fin 583)" "$FI_EMPTY" "Third-party scripts without SRI"
assert_skips "P-584 empty tree: not applicable" "$(fin 584)" "$FI_EMPTY" "Non-prod bridged to prod"
assert_skips "P-585 empty tree: not applicable" "$(fin 585)" "$FI_EMPTY" "Payment initiation auth"
assert_skips "P-586 empty tree: not applicable" "$(fin 586)" "$FI_EMPTY" "OAuth token hygiene"
assert_skips "P-587 empty tree: not applicable" "$(fin 587)" "$FI_EMPTY" "Phishing-resistant MFA"
assert_skips "P-588 empty tree: not applicable" "$(fin 588)" "$FI_EMPTY" "Payment data in logs"
for n in $FI_IDS; do
  assert_fin_quiet "P-$n empty tree raises no WARN or FAIL" "$(fin $n)" "$FI_EMPTY"
done

# ---------------------------------------------------------------------------
# Branches the shared bad tree cannot reach, and path handling.
# ---------------------------------------------------------------------------
fi_tmp=$(mktemp -d)

# An empty webhook secret default in a file that does not verify signatures is a warning, not a failure.
mkdir -p "$fi_tmp/cfgonly/src"
cp "$FI_BAD/src/WebhookConfig.java" "$fi_tmp/cfgonly/src/"
assert_warns "P-582 warns (not fails) on an empty default outside a verifying file" \
  "$(fin 582)" "$fi_tmp/cfgonly" "Webhook secret default"

# Payment pages and no Content-Security-Policy anywhere.
mkdir -p "$fi_tmp/nocsp/web/checkout"
cp "$FI_BAD/web/checkout/index.html" "$fi_tmp/nocsp/web/checkout/"
assert_warns "P-583 warns when payment pages exist and no CSP is defined" \
  "$(fin 583)" "$fi_tmp/nocsp" "CSP on payment pages"

# Exclusion is by path relative to the scan root: a repository that lives under a /test/ directory still scans,
# and a root containing a space survives every loop.
mkdir -p "$fi_tmp/test/my app"
cp -R "$FI_BAD"/. "$fi_tmp/test/my app/"
assert_warns "P-580 still fires under a /test/ root containing a space"   "$(fin 580)" "$fi_tmp/test/my app" "Cross-account role trust"
assert_warns "P-581 still fires under a /test/ root containing a space"   "$(fin 581)" "$fi_tmp/test/my app" "Secrets in function environments"
assert_warns "P-583 still fires under a /test/ root containing a space"   "$(fin 583)" "$fi_tmp/test/my app" "Third-party scripts without SRI"
assert_warns "P-584 still fires under a /test/ root containing a space"   "$(fin 584)" "$fi_tmp/test/my app" "Non-prod bridged to prod"
assert_warns "P-585 still fires under a /test/ root containing a space"   "$(fin 585)" "$fi_tmp/test/my app" "Payment initiation auth"
assert_warns "P-587 still fires under a /test/ root containing a space"   "$(fin 587)" "$fi_tmp/test/my app" "MFA off in IdP policy"
assert_warns "P-588 still fires under a /test/ root containing a space"   "$(fin 588)" "$fi_tmp/test/my app" "Debug logging in production"
rm -rf "$fi_tmp"

# ---------------------------------------------------------------------------
# Findings must not carry text from scanned files. A flagged line can hold a
# credential, a card number or a token, and reports go to CI artifacts. Two
# guards, as in the post-quantum family: every WARN/FAIL findings argument is
# routed through _pq_show (static), and a marker string planted on a flagged
# line of the bad tree never reaches any check's output (behavioural), while
# the location of that very line does.
# ---------------------------------------------------------------------------
fi_bypass=0
for n in $FI_IDS; do
  f="$(fin $n)"
  # Every record WARN/FAIL line must build its findings argument through _pq_show.
  if grep -E '^[[:space:]]*record "(WARN|FAIL)"' "$f" | grep -qv '\$(printf .* | _pq_show)"$'; then
    fi_bypass=$((fi_bypass + 1)); echo "    P-$n has a WARN/FAIL record whose findings argument bypasses _pq_show"
  fi
  if [[ "$(grep -cE '^[[:space:]]*record "(WARN|FAIL)"' "$f")" -lt 1 ]]; then
    fi_bypass=$((fi_bypass + 1)); echo "    P-$n has no WARN/FAIL record at all"
  fi
done
assert "every WARN/FAIL findings argument goes through the location-only formatter" "$fi_bypass" "0"

fi_marker_for() {
  case "$1" in
    580) echo "FINMARK580 infra/aws/vendor-role.tf" ;;
    581) echo "FINMARK581 db/schema.sql" ;;
    582) echo "FINMARK582 src/webhooks/stripe.js" ;;
    583) echo "FINMARK583 web/checkout/index.html" ;;
    584) echo "FINMARK584 infra/network.tf" ;;
    585) echo "FINMARK585 src/payouts.js" ;;
    586) echo "FINMARK586 src/oauth_client.js" ;;
    587) echo "FINMARK587 infra/idp.tf" ;;
    588) echo "FINMARK588 src/payments/charge.js" ;;
  esac
}

fi_all_out=""
for n in $FI_IDS; do
  read -r marker rel <<< "$(fi_marker_for "$n")"
  out="$(fin_records "$(fin $n)" "$FI_BAD")"
  fi_all_out="$fi_all_out$out
"
  line="$(grep -n "$marker" "$FI_BAD/$rel" | head -1 | cut -d: -f1)"
  assert "P-$n bad tree carries its $marker marker on line $line of $rel" "$([[ -n "$line" ]] && echo yes || echo no)" "yes"
  assert "P-$n never echoes the planted marker $marker" \
    "$([[ "$out" == *"$marker"* ]] && echo leaked || echo clean)" "clean"
  assert "P-$n reports the marked line as $rel:$line" \
    "$([[ "$out" == *"FINDING:"*"/$rel:$line"* ]] && echo yes || echo no)" "yes"
done
for n in $FI_IDS; do
  read -r marker rel <<< "$(fi_marker_for "$n")"
  assert "no check echoes the marker of P-$n ($marker)" \
    "$([[ "$fi_all_out" == *"$marker"* ]] && echo leaked || echo clean)" "clean"
done

# Findings are bare locations: a path and a line number and nothing else, on every check and every tree.
fi_not_loc=0
for n in $FI_IDS; do
  for tree in "$FI_BAD" "$FI_CLEAN" "$FI_EMPTY"; do
    cnt=$(fin_records "$(fin $n)" "$tree" | sed -n 's/^FINDING://p' | grep -v '^$' | grep -cvE '^[^:]+:[0-9]+$' | tr -d ' ')
    fi_not_loc=$((fi_not_loc + cnt))
  done
done
assert "every finding line is path:line and nothing else" "$fi_not_loc" "0"

fi_unnamed=0
for n in $FI_IDS; do
  cnt=$(fin_records "$(fin $n)" "$FI_BAD" | sed -n 's/^FINDING://p' | grep -cE '^[^:]+:[0-9]+$' | tr -d ' ')
  [[ "$cnt" -ge 1 ]] || { fi_unnamed=$((fi_unnamed + 1)); echo "    P-$n named no file:line on the bad tree"; }
done
assert "every check names at least one file:line location on the bad tree" "$fi_unnamed" "0"

# Fixtures hold no real secret shapes.
fi_shapes=$(grep -rIlE 'AKIA[0-9A-Z]{16}|sk_live_|whsec_|-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{20}|xox[bp]-' "$FI_BAD" "$FI_CLEAN" "$FI_EMPTY" 2>/dev/null || true)
assert "fixture trees contain no real credential shapes" "$fi_shapes" ""

# ---------------------------------------------------------------------------
# Parser failures and pipeline status. Two review findings, one category each:
#
# 1. A parser (awk) that fails must never read as "nothing found". The sites are
#    wrapped by _fin_awk, which keeps the status; the failed site records no PASS
#    or SKIP, and the check ends in a WARN naming the files it was given.
# 2. A status must never come from a pipeline whose reader exits early. Under
#    pipefail, `printf "$big" | grep -q x` takes SIGPIPE once the output outgrows
#    the pipe buffer, `! pipeline` is then true, and a check that has findings
#    reports SKIP. The readers are here-strings now.
# ---------------------------------------------------------------------------
FI_PARSE_REF=$(sed -n '/# --- fin-parse:begin/,/# --- fin-parse:end/p' "$(fin 580)" | cksum)
assert_true "the parser-coverage block in P-580 is non-empty" \
  "$([[ -n "$(sed -n '/# --- fin-parse:begin/,/# --- fin-parse:end/p' "$(fin 580)")" ]] && echo true || echo false)"
for n in $FI_IDS; do
  f="$(fin $n)"
  assert "P-$n parser-coverage block is identical to P-580's" \
    "$(sed -n '/# --- fin-parse:begin/,/# --- fin-parse:end/p' "$f" | cksum)" "$FI_PARSE_REF"
  assert "P-$n carries the fin-parse begin and end markers exactly once" \
    "$(grep -cE '^# --- fin-parse:(begin|end)' "$f")" "2"
  assert "P-$n runs every awk parser through _fin_awk (one xargs awk call, in the helper)" \
    "$(grep -c 'xargs -0 awk' "$f" | tr -d ' ')" "1"
  assert "P-$n has no pipe into grep -q (an early-exiting reader under pipefail)" \
    "$(grep -cE '\|[[:space:]]*(grep|egrep)[[:space:]]+-[a-zA-Z]*q' "$f" | tr -d ' ')" "0"
  assert "P-$n ends by reporting parser coverage" \
    "$(tail -n 1 "$f")" "_fin_parse_report \"P-$n\""
done

# A parser that fails like a broken or unsupported awk: every multi-line awk program (the checks'
# parsers) exits 2; one-line filters, which the shared helper block also uses, still work.
fi_shim=$(mktemp -d)
fi_real_awk="$(command -v awk)"
cat > "$fi_shim/awk" <<SHIM
#!/bin/bash
for a in "\$@"; do
  case "\$a" in *\$'\n'*) echo "awk: parser error" >&2; exit 2 ;; esac
done
exec "$fi_real_awk" "\$@"
SHIM
chmod +x "$fi_shim/awk"

# assert_fin_absent <description> <check_file> <fixture_dir> <status> <label>
assert_fin_absent() {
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

fi_awk_labels() {
  case "$1" in
    580) echo "Cross-account role trust|Entra ID credentials and permissions|GCP owner and editor bindings" ;;
    581) echo "Keys stored beside ciphertext|Key file beside encrypted data|Secrets in function environments" ;;
    582) echo "Signature check skipped without header|Algorithm fallback accepts|Payload trusted without re-fetch" ;;
    583) echo "Third-party scripts without SRI|Permissive CSP" ;;
    584) echo "Non-prod bridged to prod|Non-prod uses prod endpoints|Non-prod exposed to the internet" ;;
    585) echo "Payment initiation auth" ;;
    586) echo "Refresh tokens without expiry|Retired integration credentials" ;;
    587) echo "Phishing-resistant MFA|MFA off in IdP policy|Weak factors sufficient|Phishing-resistant authenticator" ;;
    588) echo "Debug logging in production" ;;
  esac
}

fi_saved_path="$PATH"
export PATH="$fi_shim:$PATH"
for n in $FI_IDS; do
  assert_warns "P-$n warns that a file could not be parsed when awk fails (bad tree)"   "$(fin $n)" "$FI_BAD"   "Parser coverage"
  assert_warns "P-$n warns that a file could not be parsed when awk fails (clean tree)" "$(fin $n)" "$FI_CLEAN" "Parser coverage"
  while IFS= read -r label; do
    assert_fin_absent "P-$n records no PASS for '$label' when its parser failed" "$(fin $n)" "$FI_BAD" "PASS" "$label"
    assert_fin_absent "P-$n records no SKIP for '$label' when its parser failed" "$(fin $n)" "$FI_BAD" "SKIP" "$label"
  done <<< "$(fi_awk_labels "$n" | tr '|' '\n')"
done
export PATH="$fi_saved_path"

# The report fires only on a real failure: with a working awk none of the trees produces it, and an
# empty tree (nothing handed to a parser) does not either, even under the failing awk.
for n in $FI_IDS; do
  for tree in "$FI_BAD" "$FI_CLEAN" "$FI_EMPTY"; do
    assert_fin_absent "P-$n reports no parser failure with a working awk ($(basename "$tree"))" "$(fin $n)" "$tree" "WARN" "Parser coverage"
  done
  # P-581's key-beside-dump parser always runs, over the output of its own find, so it is the one
  # parser that is exercised (and can fail) on a tree with nothing to scan.
  [[ "$n" != "581" ]] || continue
  export PATH="$fi_shim:$PATH"
  assert_fin_absent "P-$n reports no parser failure on the empty tree even with a failing awk" "$(fin $n)" "$FI_EMPTY" "WARN" "Parser coverage"
  export PATH="$fi_saved_path"
done
export PATH="$fi_shim:$PATH"
assert_warns "P-581 reports a failed parser even on the empty tree: its key-file parser always runs" "$(fin 581)" "$FI_EMPTY" "Parser coverage"
export PATH="$fi_saved_path"
rm -rf "$fi_shim"

# fin_run_strict <check_file> <fixture_dir>: as the real runner executes a check, under pipefail.
fin_run_strict() {
  _HARNESS_FIXTURE="$2" _HARNESS_CHECK="$1" bash --noprofile --norc <<'FINSTRICT' 2>/dev/null
unset -f grep 2>/dev/null || true
set -uo pipefail
record() { printf 'RESULT:%s:%s\n' "$1" "$2"; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
FINSTRICT
}

# A tree whose parser output is far larger than the 64 KB pipe buffer: a thousand non-production
# environment files (P-584 prints one S line each, with its long path) and a thousand identity-provider
# policy files (P-587 prints one H line each), plus the bad tree's real findings and a passkey policy
# that sorts first so the W line is among the earliest output.
fi_big=$(mktemp -d)
mkdir -p "$fi_big/infra"
cp "$FI_BAD/infra/network.tf" "$FI_BAD/infra/idp.tf" "$fi_big/infra/"
fi_pad="$(printf '%0120d' 0)"
printf 'resource "okta_policy_mfa" "passkeys" {\n  name = "passkeys"\n  webauthn = true\n}\n' > "$fi_big/infra/aaa-passkeys.tf"
fi_i=0
while [[ $fi_i -lt 1000 ]]; do
  printf 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n' > "$fi_big/infra/staging-$fi_i-$fi_pad.tf"
  printf 'resource "okta_policy_rule_signon" "p" {\n  name = "x"\n}\n' > "$fi_big/infra/idp-$fi_i-$fi_pad.tf"
  fi_i=$((fi_i + 1))
done

fi_out584="$(fin_run_strict "$(fin 584)" "$fi_big")"
assert "P-584 under pipefail reports the bridge when its parser output exceeds the pipe buffer" \
  "$(printf '%s\n' "$fi_out584" | grep -c '^RESULT:WARN:P-584 Non-prod bridged to prod')" "1"
assert "P-584 under pipefail does not SKIP when its parser output exceeds the pipe buffer" \
  "$(printf '%s\n' "$fi_out584" | grep -c '^RESULT:SKIP:P-584')" "0"

fi_out587="$(fin_run_strict "$(fin 587)" "$fi_big")"
assert "P-587 under pipefail reports MFA off when its parser output exceeds the pipe buffer" \
  "$(printf '%s\n' "$fi_out587" | grep -c '^RESULT:WARN:P-587 MFA off in IdP policy')" "1"
assert "P-587 under pipefail does not SKIP when its parser output exceeds the pipe buffer" \
  "$(printf '%s\n' "$fi_out587" | grep -c '^RESULT:SKIP:P-587')" "0"
assert "P-587 under pipefail sees the passkey policy when its parser output exceeds the pipe buffer" \
  "$(printf '%s\n' "$fi_out587" | grep -c '^RESULT:PASS:P-587 Phishing-resistant authenticator')" "1"
rm -rf "$fi_big"
