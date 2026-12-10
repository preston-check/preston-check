# shellcheck shell=bash
###############################################################################
# tests/lib/test_pqc_checks.sh — Behavioural tests for the post-quantum family
#
# Relies on assert_warns/assert_passes/assert_fails/assert_skips and
# run_check_output from _check_harness.sh (loaded first). Covers P-361..P-378
# plus the --pqc / --tag run mode.
#
# Three fixture trees under testdata/ (not tests/, which the checks exclude):
#   pqc-bad    every classical-crypto check has something to find. It must hold
#              no post-quantum code at all: P-361/364/365/367/369 treat PQ code
#              anywhere in the repository as migration evidence.
#   pqc-bad-impl  post-quantum code done badly, for P-372..P-374 only; kept apart
#              from pqc-bad for exactly that reason
#   pqc-clean  the migrated counterpart, plus the look-alikes that cause false
#              positives in this domain (RainbowKit, KyberSwap, lmsClient) and a
#              tests/ directory that uses the flagged primitives on purpose
#   pqc-empty  nothing cryptographic at all
###############################################################################

echo "--- Post-quantum check tests ---"

source "$ROOT/lib/check_metadata.sh"

CHECKS="$ROOT/checks"
PQ_BAD="$ROOT/testdata/pqc-bad"
PQ_BAD_IMPL="$ROOT/testdata/pqc-bad-impl"
PQ_CLEAN="$ROOT/testdata/pqc-clean"
PQ_EMPTY="$ROOT/testdata/pqc-empty"

PQ_IDS="361 362 363 364 365 366 367 368 369 370 371 372 373 374 375 376 377 378"

pq() { ls "$CHECKS"/"$1"-*.sh | head -1; }

# assert_quiet <description> <check_file> <fixture_dir>
# No WARN and no FAIL: the false-positive guard.
assert_quiet() {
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
# Structure: the shared helper block is byte-identical in every check, and the
# metadata contract holds.
# ---------------------------------------------------------------------------
ref_sum=""
for n in $PQ_IDS; do
  sum=$(sed -n '/# --- pqc-common:begin/,/# --- pqc-common:end/p' "$(pq $n)" | cksum)
  [[ -z "$ref_sum" ]] && ref_sum="$sum"
  assert "P-$n shared helper block is identical to P-361's" "$sum" "$ref_sum"
done
assert_true "shared helper block is non-empty" \
  "$([[ -n "$(sed -n '/# --- pqc-common:begin/,/# --- pqc-common:end/p' "$(pq 361)")" ]] && echo true || echo false)"

for n in 360 $PQ_IDS; do
  parse_check_metadata "$(pq $n)"
  assert "P-$n id matches its filename"          "$META_ID" "P-$n"
  assert "P-$n is tagged pqc"                    "$([[ ",$META_TAGS," == *,pqc,* ]] && echo yes || echo no)" "yes"
  assert "P-$n declares a NIST framework token"  "$([[ "$META_FRAMEWORKS" == *NIST-* ]] && echo yes || echo no)" "yes"
  assert "P-$n is a core-tier static-grep check" "$META_RUNTIME_CLASS" "static-grep"
done

# ---------------------------------------------------------------------------
# Bad tree: every check finds something, at the expected status.
# ---------------------------------------------------------------------------
assert_warns "P-361 bad: classical key agreement with no ML-KEM"      "$(pq 361)" "$PQ_BAD" "PQ key exchange"

assert_warns "P-362 bad: TLS 1.2 ceiling"                              "$(pq 362)" "$PQ_BAD" "TLS 1.2 ceiling"
assert_warns "P-362 bad: classical-only group pin"                     "$(pq 362)" "$PQ_BAD" "Classical-only key-exchange groups"
assert_fails "P-362 bad: static RSA key exchange"                      "$(pq 362)" "$PQ_BAD" "Static RSA key exchange"

assert_warns "P-363 bad: SSH KexAlgorithms without a PQ hybrid"        "$(pq 363)" "$PQ_BAD" "SSH key exchange"
assert_warns "P-363 bad: RSA host key types"                           "$(pq 363)" "$PQ_BAD" "SSH host and user key types"
assert_warns "P-363 bad: IPsec proposal without an additional KE"      "$(pq 363)" "$PQ_BAD" "IPsec key exchange"
assert_warns "P-363 bad: WireGuard peers without a PresharedKey"       "$(pq 363)" "$PQ_BAD" "WireGuard preshared keys"

assert_warns "P-364 bad: RSA and ECDSA signing, no PQ signature"       "$(pq 364)" "$PQ_BAD" "Signature agility"
assert_warns "P-365 bad: classical release signing"                    "$(pq 365)" "$PQ_BAD" "Release signing chain"
assert_warns "P-366 bad: classical CA key generation"                  "$(pq 366)" "$PQ_BAD" "Classical certificate keys"
assert_warns "P-366 bad: ten-year certificate lifetime"                "$(pq 366)" "$PQ_BAD" "Long-lived certificates"
assert_warns "P-367 bad: RSA-OAEP wrapping with no ML-KEM"             "$(pq 367)" "$PQ_BAD" "Asymmetric key wrapping"
assert_warns "P-368 bad: AES-128 key generation (Java, two lines)"     "$(pq 368)" "$PQ_BAD" "Symmetric key strength"

assert_warns "P-369 bad: raw ecrecover with no EIP-1271"               "$(pq 369)" "$PQ_BAD" "Contract signature validation"
assert_warns "P-369 bad: secp256k1 wallet keys, no PQ path"            "$(pq 369)" "$PQ_BAD" "Wallet key types"
assert_warns "P-369 bad: threshold ECDSA stack"                        "$(pq 369)" "$PQ_BAD" "Threshold signing stack"
assert_warns "P-370 bad: fixed deposit address constant"               "$(pq 370)" "$PQ_BAD" "Fixed receive addresses"
assert_warns "P-370 bad: Taproot output"                               "$(pq 370)" "$PQ_BAD" "Taproot and P2PK outputs"
assert_warns "P-371 bad: Groth16 over bn128, no hash-based proofs"     "$(pq 371)" "$PQ_BAD" "Pairing-based crypto"

assert_fails "P-372 bad: SIKE is broken"                               "$(pq 372)" "$PQ_BAD_IMPL" "Broken PQ algorithms"
assert_warns "P-372 bad: round-3 Kyber identifiers"                    "$(pq 372)" "$PQ_BAD_IMPL" "Pre-standard PQ algorithms"
assert_warns "P-373 bad: hand-written NTT and Barrett reduction"       "$(pq 373)" "$PQ_BAD_IMPL" "Hand-written lattice arithmetic"
assert_fails "P-373 bad: derandomised encapsulation outside tests"     "$(pq 373)" "$PQ_BAD_IMPL" "Derandomised encapsulation"
assert_warns "P-374 bad: XMSS with no state persistence"               "$(pq 374)" "$PQ_BAD_IMPL" "Stateful hash-signature state"

assert_warns "P-375 bad: algorithm literals at many call sites"        "$(pq 375)" "$PQ_BAD" "Crypto-agility"
assert_warns "P-376 bad: VARCHAR(128) signature and VARCHAR(66) key"   "$(pq 376)" "$PQ_BAD" "Storage column sizes"
assert_warns "P-376 bad: SIGNATURE_LENGTH = 64"                        "$(pq 376)" "$PQ_BAD" "Fixed artefact sizes"
assert_warns "P-377 bad: no CBOM"                                      "$(pq 377)" "$PQ_BAD" "Cryptography inventory"
assert_warns "P-377 bad: no migration plan"                            "$(pq 377)" "$PQ_BAD" "PQC migration plan"
assert_warns "P-378 bad: RSA and secp256k1 KMS key specs"              "$(pq 378)" "$PQ_BAD" "KMS and HSM key specs"

# ---------------------------------------------------------------------------
# Clean tree: the migrated counterpart passes where there is a PASS path...
# ---------------------------------------------------------------------------
assert_passes "P-361 clean: hybrid ML-KEM present"                     "$(pq 361)" "$PQ_CLEAN" "PQ key exchange"
assert_passes "P-362 clean: TLS 1.3 allowed"                           "$(pq 362)" "$PQ_CLEAN" "TLS 1.2 ceiling"
assert_passes "P-362 clean: hybrid group configured"                   "$(pq 362)" "$PQ_CLEAN" "Classical-only key-exchange groups"
assert_passes "P-362 clean: static RSA in tests/ is excluded"          "$(pq 362)" "$PQ_CLEAN" "Static RSA key exchange"
assert_passes "P-363 clean: SSH hybrid KEX"                            "$(pq 363)" "$PQ_CLEAN" "SSH key exchange"
assert_passes "P-363 clean: IPsec additional key exchange"             "$(pq 363)" "$PQ_CLEAN" "IPsec key exchange"
assert_passes "P-363 clean: WireGuard preshared key"                   "$(pq 363)" "$PQ_CLEAN" "WireGuard preshared keys"
assert_passes "P-364 clean: ML-DSA alongside ES256"                    "$(pq 364)" "$PQ_CLEAN" "Signature agility"
assert_passes "P-365 clean: PQ signing algorithm configured"           "$(pq 365)" "$PQ_CLEAN" "Release signing chain"
assert_passes "P-366 clean: PQ root with short-lived classical leaf"   "$(pq 366)" "$PQ_CLEAN" "Classical certificate keys"
assert_passes "P-367 clean: wrapping plus ML-KEM"                      "$(pq 367)" "$PQ_CLEAN" "Asymmetric key wrapping"
assert_passes "P-369 clean: PQ signing path present"                   "$(pq 369)" "$PQ_CLEAN" "Wallet key types"
assert_passes "P-371 clean: STARK alongside the Groth16 wrapper"       "$(pq 371)" "$PQ_CLEAN" "Pairing-based crypto"
assert_passes "P-372 clean: only final FIPS names"                     "$(pq 372)" "$PQ_CLEAN" "PQ algorithm names"
assert_passes "P-373 clean: no hand-written lattice code"              "$(pq 373)" "$PQ_CLEAN" "Hand-written lattice arithmetic"
assert_passes "P-373 clean: no derandomised encapsulation"             "$(pq 373)" "$PQ_CLEAN" "Derandomised encapsulation"
assert_passes "P-374 clean: XMSS with atomic state persistence"        "$(pq 374)" "$PQ_CLEAN" "Stateful hash-signature state"
assert_passes "P-375 clean: algorithm comes from configuration"        "$(pq 375)" "$PQ_CLEAN" "Crypto-agility"
assert_passes "P-377 clean: CBOM present"                              "$(pq 377)" "$PQ_CLEAN" "Cryptography inventory"
assert_passes "P-377 clean: migration plan with a timeline"            "$(pq 377)" "$PQ_CLEAN" "PQC migration plan"
assert_passes "P-378 clean: PQ key spec provisioned"                   "$(pq 378)" "$PQ_CLEAN" "KMS and HSM key specs"
assert_skips  "P-368 clean: no AES-128"                                "$(pq 368)" "$PQ_CLEAN"
assert_skips  "P-370 clean: KyberSwap router is not a deposit address" "$(pq 370)" "$PQ_CLEAN"
assert_skips  "P-376 clean: columns are TEXT"                          "$(pq 376)" "$PQ_CLEAN"

# ...and, for every check, raises nothing at all. This is the false-positive
# guard: the clean tree holds RainbowKit, KyberSwap, lmsClient, prose about
# kyber and RSA, and a tests/ directory using flagged primitives on purpose.
for n in $PQ_IDS; do
  assert_quiet "P-$n clean tree raises no WARN or FAIL" "$(pq $n)" "$PQ_CLEAN"
done

# ---------------------------------------------------------------------------
# Empty tree: nothing cryptographic means nothing to report.
# ---------------------------------------------------------------------------
for n in $PQ_IDS; do
  assert_skips "P-$n empty tree: not applicable" "$(pq $n)" "$PQ_EMPTY"
  assert_quiet "P-$n empty tree raises no WARN or FAIL" "$(pq $n)" "$PQ_EMPTY"
done

# ---------------------------------------------------------------------------
# Path handling: exclusion is by path relative to the scan root, and paths with
# spaces survive every loop.
# ---------------------------------------------------------------------------
tmp_root=$(mktemp -d)
mkdir -p "$tmp_root/test/my app"
cp -R "$PQ_BAD"/. "$tmp_root/test/my app/"
assert_warns "P-361 still fires when the repository lives under a /test/ directory" \
  "$(pq 361)" "$tmp_root/test/my app" "PQ key exchange"
assert_warns "P-362 handles a scan root containing a space (Go group-pin loop)" \
  "$(pq 362)" "$tmp_root/test/my app" "Classical-only key-exchange groups"
assert_warns "P-363 handles a scan root containing a space (WireGuard loop)" \
  "$(pq 363)" "$tmp_root/test/my app" "WireGuard preshared keys"
rm -rf "$tmp_root"

# Findings must never echo key material: WireGuard files hold private keys.
wg_out=$(_HARNESS_FIXTURE="$PQ_BAD" _HARNESS_CHECK="$(pq 363)" bash --noprofile --norc <<'WG' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf '%s | %s | %s | %s\n' "$1" "$2" "$3" "${4:-}"; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
WG
)
assert "P-363 reports the WireGuard finding by file and count" \
  "$([[ "$wg_out" == *"wg0.conf: 2 peer(s), 0 preshared key(s)"* ]] && echo yes || echo no)" "yes"
assert "P-363 never echoes a PrivateKey or PresharedKey line" \
  "$([[ "$wg_out" == *PLACEHOLDER* ]] && echo leaked || echo clean)" "clean"

# ---------------------------------------------------------------------------
# Findings must not carry credentials. A matched line can hold a literal key, a
# -storepass flag or a one-line JWK with its private parameter, and reports go to
# CI artifacts. Heuristic masking of such lines had bypasses (each fix invited the
# next), so findings are locations only: file:line, never text from scanned files.
# Two guards: every findings argument is routed through _pq_show (static), and no
# marker secret planted in pqc-secrets reaches any check's output (behavioural).
# ---------------------------------------------------------------------------
PQ_SECRETS="$ROOT/testdata/pqc-secrets"

bypassing=0
for n in $PQ_IDS; do
  # A record() call that builds its findings argument from matched lines must use _pq_show.
  if grep -E 'record "(WARN|FAIL)".*\$\(printf' "$(pq $n)" | grep -qv '_pq_show'; then
    bypassing=$((bypassing + 1)); echo "    P-$n has a findings argument that bypasses _pq_show"
  fi
done
assert "every findings argument goes through the location-only formatter" "$bypassing" "0"

leak_out=""
for n in $PQ_IDS; do
  leak_out="$leak_out$(_HARNESS_FIXTURE="$PQ_SECRETS" _HARNESS_CHECK="$(pq $n)" bash --noprofile --norc <<'LEAK' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf '%s | %s | %s | %s\n' "$1" "$2" "$3" "${4:-}"; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
LEAK
)
"
done
for marker in \
  deadbeefdeadbeef "test test test test" fixture-hmac-secret-value fixture-passphrase-value \
  changeit-fixture-pass fixture-pass-value FIXTURE_PRIVATE_PARAMETER 4c0883a69102937d \
  0123456789abcdef0123456789abcdef \
  fixture-hmac-secret-two fixture-json-password fixture-seed-phrase-value \
  fixture-signtool-pass "fixture quoted passphrase" fixture-key-0123; do
  assert "no check echoes the planted secret '$marker'" \
    "$([[ "$leak_out" == *"$marker"* ]] && echo leaked || echo clean)" "clean"
done
assert "findings still name the offending files and lines" \
  "$([[ "$leak_out" == *wallet.ts* && "$leak_out" == *release.sh* && "$leak_out" == *jwks.json* ]] && echo yes || echo no)" "yes"

# Findings are bare locations: a file path and a line number, no source text.
loc_out=$(_HARNESS_FIXTURE="$PQ_BAD" _HARNESS_CHECK="$(pq 367)" bash --noprofile --norc <<'LOC' 2>/dev/null | sed -n 's/^FINDING://p'
unset -f grep 2>/dev/null || true
record() { [[ -n "${4:-}" ]] && printf '%s\n' "$4" | sed 's/^/FINDING:/'; return 0; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
LOC
)
assert "findings are file:line locations" \
  "$([[ "$loc_out" == */src/backup.ts:[0-9]* ]] && echo yes || echo no)" "yes"
assert "findings carry no scanned source text" \
  "$([[ "$loc_out" == *publicEncrypt* || "$loc_out" == *RSA_PKCS1_OAEP_PADDING* ]] && echo text || echo none)" "none"
assert "every finding line is path:line and nothing else" \
  "$(printf '%s\n' "$loc_out" | grep -v '^$' | grep -cvE '^[^:]+:[0-9]+$' | tr -d ' ')" "0"

# ---------------------------------------------------------------------------
# Run mode: --pqc, --tag and the exposure summary, through the real CLI.
# ---------------------------------------------------------------------------
pq_cli() {
  # strip ANSI: remove ESC, then the bracketed colour codes left behind
  (cd "$1" && shift && PRESTON_TELEMETRY=off bash "$ROOT/preston-check.sh" "$@" 2>&1) \
    | tr -d '\033' | tr '\r' '\n' | sed 's/\[[0-9;]*[mK]//g'
}

pqc_out=$(pq_cli "$PQ_BAD" --pqc --airgap --ci-soft)
assert_contains "--pqc announces the post-quantum mode"        "$pqc_out" "POST-QUANTUM"
assert_contains "--pqc prints the exposure summary"            "$pqc_out" "POST-QUANTUM EXPOSURE"
rows=$(printf '%s\n' "$pqc_out" | grep -E '^\[ *(PASS|WARN|FAIL|SKIP)\]' || true)
non_pq=$(printf '%s\n' "$rows" | grep -vE '\] (\[UNVERIFIED\] )?P-3(6[0-9]|7[0-8]) ' || true)
assert "--pqc runs only post-quantum checks (rows outside P-360..P-378)" "$non_pq" ""
distinct=$(printf '%s\n' "$rows" | grep -oE 'P-3(6[0-9]|7[0-8]) ' | sort -u | wc -l | tr -d ' ')
assert "--pqc reports all nineteen post-quantum checks on the bad tree" "$distinct" "19"

tag_out=$(pq_cli "$PQ_BAD" --tag pqc --airgap --ci-soft)
tag_distinct=$(printf '%s\n' "$tag_out" | grep -E '^\[ *(PASS|WARN|FAIL|SKIP)\]' | grep -oE 'P-3(6[0-9]|7[0-8]) ' | sort -u | wc -l | tr -d ' ')
assert "--tag pqc selects the same nineteen checks"            "$tag_distinct" "19"
assert "--tag pqc has no exposure summary (that is --pqc only)" \
  "$([[ "$tag_out" == *"POST-QUANTUM EXPOSURE"* ]] && echo shown || echo absent)" "absent"

none_out=$(pq_cli "$PQ_BAD" --tag no-such-tag --airgap --ci-soft)
assert_contains "--tag with an unknown tag runs zero checks"   "$none_out" "(0 checks run)"

light_out=$(pq_cli "$PQ_BAD" --pqc --light --airgap --ci-soft)
assert "--pqc overrides --light (light mode would select nothing)" \
  "$([[ "$light_out" == *"(0 checks run)"* ]] && echo empty || echo ran)" "ran"

# --framework FIPS is a substring match on the frameworks metadata (the runner's
# should_run_check). Asserted on the metadata directly: a CLI run would parse all
# ~1,400 checks' metadata, which takes minutes on bash 3.2 and tests the existing
# filter rather than this family. Fifteen of the nineteen map to a FIPS standard;
# P-370, P-371, P-375 and P-377 have no honest FIPS mapping and are reached
# through --pqc.
fips_count=0
for n in 360 $PQ_IDS; do
  parse_check_metadata "$(pq $n)"
  if printf '%s' "$META_FRAMEWORKS" | grep -qi 'FIPS'; then fips_count=$((fips_count + 1)); fi
done
assert "--framework FIPS reaches fifteen of the nineteen post-quantum checks" "$fips_count" "15"
