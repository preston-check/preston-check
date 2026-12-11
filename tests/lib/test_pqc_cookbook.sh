# shellcheck shell=bash
# shellcheck disable=SC2034  # the size table is reference data: not every row is asserted against yet
###############################################################################
# tests/lib/test_pqc_cookbook.sh — the post-quantum checks measured against an
# outside reference: the Post-Quantum Cookbook (written 2026-12-10, every example
# compiled and run, claims labelled RAN / READ / JUDGEMENT).
#
# The cookbook is treated as an oracle, not as text to paraphrase. Its tables are
# data below, and a check that disagrees with a row fails. Each section names the
# chapter or lesson it comes from, so a failure says which statement was violated.
#
#   1  Sizes, exactly (chapter 2): the sizes the docs and check metadata quote, the
#      cookbook's own token arithmetic, and the thresholds P-376 uses.
#   2  Lesson 11 and chapter 8 recipe 2 (age): a post-quantum recipient is not a
#      finding, recipient kinds do not mix, a pinned tool older than 1.3.0 has no
#      post-quantum recipient.
#   3  Lesson 9 and chapter 5 "what silently turns the hybrid off": Go runtime
#      switches, the rustls ring provider and custom kx_groups, OpenSSL group lists.
#   4  Chapter 1 clock: IR 8547 is final, not a draft.
###############################################################################

echo "--- Post-quantum cookbook oracle tests ---"

PCB_CHECKS="$ROOT/checks"
pcb() { ls "$PCB_CHECKS"/"$1"-*.sh | head -1; }

# pcb_full <check_file> <dir>: one REC:status|label line per record, then FND:<finding> lines.
pcb_full() {
  _HARNESS_FIXTURE="$2" _HARNESS_CHECK="$1" bash --noprofile --norc <<'PCBFULL' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf 'REC:%s|%s|%s\n' "$1" "$2" "$3"; [[ -n "${4:-}" ]] && printf '%s\n' "$4" | sed 's/^/FND:/'; return 0; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
PCBFULL
}
# pcb_has <full_output> <status> <label fragment>: yes if such a record exists.
pcb_has() { printf '%s\n' "$1" | grep -qE "^REC:$2\|[^|]*$3" && echo yes || echo no; }
# pcb_files <full_output> <status> <label fragment>: sorted, de-duplicated file names that carry a finding.
pcb_files() {
  printf '%s\n' "$1" | awk -v st="$2" -v lb="$3" '
    /^REC:/ { on = (index($0, "REC:" st "|") == 1 && index($0, lb) > 0); next }
    /^FND:/ { if (on) { p = substr($0, 5); sub(/:[0-9]+$/, "", p); n = split(p, a, "/"); print a[n] } }' | sort -u | tr '\n' ' '
}
pcb_tree() { mktemp -d; }
# pcb_put <dir> <relative path>: write stdin to the file, creating directories.
pcb_put() { mkdir -p "$(dirname "$1/$2")"; cat > "$1/$2"; }

# ---------------------------------------------------------------------------
# 1. Sizes, exactly (chapter 2). Bytes: public key, signature or ciphertext.
# ---------------------------------------------------------------------------
KEM512_PK=800;  KEM512_CT=768
KEM768_PK=1184; KEM768_CT=1088
KEM1024_PK=1568; KEM1024_CT=1568
DSA44_PK=1312; DSA44_SIG=2420
DSA65_PK=1952; DSA65_SIG=3309
DSA87_PK=2592; DSA87_SIG=4627
SLH128S_SIG=7856; SLH128F_SIG=17088
XWING_PK=1216; XWING_CT=1120
TLS_HYBRID_SHARE=1216                  # X25519MLKEM768 client share, RFC 10024
ED25519_SIG=64
DUAL_SIG=3384                          # Ed25519 + ML-DSA-65 with an 11-byte header
CERT_DSA44=3932                        # minimal ML-DSA-44 certificate
COOKIE_FLOOR=4096                      # RFC 6265 floor that browsers must support

pcb_comma() { printf '%s' "$1" | sed -e :a -e 's/\(.*[0-9]\)\([0-9]\{3\}\)/\1,\2/;ta'; }
# Unpadded base64url length of n bytes.
pcb_b64() { echo $(( (8 * $1 + 5) / 6 )); }

# The cookbook's token arithmetic: a 302-byte token carries a 64-byte signature, so 216 bytes are not signature.
TOKEN_BASE=$(( 302 - $(pcb_b64 $ED25519_SIG) ))
assert "cookbook token arithmetic: 302 bytes with an Ed25519 signature leaves 216 for header and payload" "$TOKEN_BASE" "216"
assert "an ML-DSA-44 signed token is 3,443 bytes (cookbook)" "$(( TOKEN_BASE + $(pcb_b64 $DSA44_SIG) ))" "3443"
assert "an ML-DSA-65 signed token is 4,628 bytes (cookbook)" "$(( TOKEN_BASE + $(pcb_b64 $DSA65_SIG) ))" "4628"
assert "an ML-DSA-87 signed token is 6,386 bytes (cookbook)" "$(( TOKEN_BASE + $(pcb_b64 $DSA87_SIG) ))" "6386"
assert "a dual-signed token is 4,728 bytes (cookbook)" "$(( TOKEN_BASE + $(pcb_b64 $DUAL_SIG) ))" "4728"
assert "an ML-DSA-65 token does not fit the 4,096-byte cookie floor; an ML-DSA-44 token does" \
  "$([[ $(( TOKEN_BASE + $(pcb_b64 $DSA65_SIG) )) -gt $COOKIE_FLOOR && $(( TOKEN_BASE + $(pcb_b64 $DSA44_SIG) )) -le $COOKIE_FLOOR ]] && echo yes || echo no)" "yes"
assert "the hybrid TLS share is the 1,184-byte ML-KEM-768 key plus a 32-byte X25519 key" "$(( KEM768_PK + 32 ))" "$TLS_HYBRID_SHARE"
assert "the X-Wing ciphertext is the 1,088-byte ML-KEM-768 ciphertext plus 32 bytes" "$(( KEM768_CT + 32 ))" "$XWING_CT"

# The sizes the shipped docs and check metadata quote must be the cookbook's.
pcb_docs="$ROOT/docs/pqc-coverage.md"
pcb_p376="$(pcb 376)"
for pair in "$DSA44_SIG:ML-DSA-44 signature" "$DSA44_PK:ML-DSA-44 public key" "$DSA65_SIG:ML-DSA-65 signature" "$DSA65_PK:ML-DSA-65 public key" \
            "$DSA87_SIG:ML-DSA-87 signature" "$DSA87_PK:ML-DSA-87 public key" "$KEM768_PK:ML-KEM-768 public key" "$KEM768_CT:ML-KEM-768 ciphertext" \
            "$SLH128S_SIG:smallest SLH-DSA signature"; do
  size="$(pcb_comma "${pair%%:*}")"
  assert "P-376 origin quotes the cookbook size $size ($(printf '%s' "${pair#*:}"))" \
    "$(grep -c "$size" "$pcb_p376" | tr -d ' ' | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes"
done
for size in "$DSA44_SIG" "$DSA65_SIG" "$DSA87_SIG" "$DSA44_PK" "$DSA65_PK" "$DSA87_PK" "$KEM768_PK" "$KEM768_CT" "$SLH128S_SIG"; do
  c="$(pcb_comma "$size")"
  assert "docs/pqc-coverage.md quotes the cookbook size $c" "$(grep -c "$c" "$pcb_docs" | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes"
done

# P-376 must flag a column that cannot hold the smallest post-quantum artefact of its kind. Smallest lattice
# artefacts: signature ML-DSA-44; public key and ciphertext ML-KEM-512; certificate ML-DSA-44; token ML-DSA-44.
sz_db="$(pcb_tree)"
pcb_case() { printf '%s\n' "$2" | pcb_put "$sz_db" "db/$1"; }
# Too small for the smallest artefact of the kind (raw bytes, or unpadded base64 characters).
pcb_case "flag-sig-char-2048.sql"   "CREATE TABLE a (signature VARCHAR(2048));"
pcb_case "flag-sig-char-3226.sql"   "CREATE TABLE a (signature VARCHAR($(( $(pcb_b64 $DSA44_SIG) - 1 ))));"
pcb_case "flag-sig-bin-2048.sql"    "CREATE TABLE a (signature VARBINARY(2048));"
pcb_case "flag-sig-bin-2419.sql"    "CREATE TABLE a (signature VARBINARY($(( DSA44_SIG - 1 ))));"
pcb_case "flag-key-char-1024.sql"   "CREATE TABLE a (public_key VARCHAR(1024));"
pcb_case "flag-key-bin-512.sql"     "CREATE TABLE a (public_key VARBINARY(512));"
pcb_case "flag-jwt-char-2048.sql"   "CREATE TABLE a (jwt VARCHAR(2048));"
pcb_case "flag-cert-char-4096.sql"  "CREATE TABLE a (certificate VARCHAR(4096));"
pcb_case "flag-ct-bin-512.sql"      "CREATE TABLE a (ciphertext VARBINARY(512));"
# Large enough for the smallest artefact, or unbounded.
pcb_case "ok-sig-char-3227.sql"     "CREATE TABLE a (signature VARCHAR($(pcb_b64 $DSA44_SIG)));"
pcb_case "ok-sig-char-4096.sql"     "CREATE TABLE a (signature VARCHAR(4096));"
pcb_case "ok-sig-bin-2420.sql"      "CREATE TABLE a (signature VARBINARY($DSA44_SIG));"
pcb_case "ok-sig-text.sql"          "CREATE TABLE a (signature TEXT);"
pcb_case "ok-key-char-1067.sql"     "CREATE TABLE a (public_key VARCHAR($(pcb_b64 $KEM512_PK)));"
pcb_case "ok-key-bin-800.sql"       "CREATE TABLE a (public_key VARBINARY($KEM512_PK));"
pcb_case "ok-jwt-char-3443.sql"     "CREATE TABLE a (jwt VARCHAR($(( TOKEN_BASE + $(pcb_b64 $DSA44_SIG) ))));"
pcb_case "ok-cert-char-8192.sql"    "CREATE TABLE a (certificate VARCHAR(8192));"
pcb_case "ok-ct-bin-768.sql"        "CREATE TABLE a (ciphertext VARBINARY($KEM512_CT));"
pcb_case "ok-unrelated.sql"         "CREATE TABLE a (username VARCHAR(64), signature_count INT, notes VARCHAR(255));"
sz_out="$(pcb_full "$(pcb 376)" "$sz_db")"
sz_flagged="$(pcb_files "$sz_out" WARN "Storage column sizes")"
sz_expect="$(cd "$sz_db" && find . -type f -name 'flag-*' | sed 's#.*/##' | sort | tr '\n' ' ')"
assert "P-376 flags every column too small for the smallest post-quantum artefact of its kind, and only those" "$sz_flagged" "$sz_expect"
rm -rf "$sz_db"

# The ORM forms (Django, Prisma, JPA), in their own tree: a record lists at most ten locations.
sz_orm="$(pcb_tree)"
printf 'class A(models.Model):\n    signature = models.CharField(max_length=2048)\n    key = models.BinaryField(max_length=512)\n' | pcb_put "$sz_orm" "app/flag-django.py"
printf 'class B(models.Model):\n    signature = models.CharField(max_length=4096)\n    public_key = models.BinaryField(max_length=800)\n' | pcb_put "$sz_orm" "app/ok-django.py"
printf 'model A {\n  signature String @db.VarChar(2048)\n}\n' | pcb_put "$sz_orm" "prisma/flag-prisma.prisma"
printf 'model B {\n  signature String @db.VarChar(4096)\n}\n' | pcb_put "$sz_orm" "prisma/ok-prisma.prisma"
printf '@Column(length = 2048) private String signature;\n' | pcb_put "$sz_orm" "src/flag-jpa.java"
printf '@Column(length = 4096) private String signature;\n' | pcb_put "$sz_orm" "src/ok-jpa.java"
printf 'CREATE TABLE a (public_key VARCHAR(1024), signature VARCHAR(4096));\n' | pcb_put "$sz_orm" "db/flag-two-columns.sql"
printf 'CREATE TABLE a (signature VARCHAR(64), public_key VARCHAR(2048));\n' | pcb_put "$sz_orm" "db/flag-two-columns-other-order.sql"
printf 'CREATE TABLE a (public_key VARCHAR(2048), signature VARCHAR(4096));\n' | pcb_put "$sz_orm" "db/ok-two-columns.sql"
orm_out="$(pcb_full "$(pcb 376)" "$sz_orm")"
orm_expect="$(cd "$sz_orm" && find . -type f -name 'flag-*' | sed 's#.*/##' | sort | tr '\n' ' ')"
assert "P-376 flags the Django, Prisma, JPA and multi-column forms by the same sizes, and only those" "$(pcb_files "$orm_out" WARN "Storage column sizes")" "$orm_expect"
rm -rf "$sz_orm"

# ---------------------------------------------------------------------------
# 2. age (lesson 11, chapter 8 recipe 2). Post-quantum recipients begin age1pq1 (age 1.3.0 and later);
#    the bech32 alphabet has no digit 1, so no classical recipient can begin that way.
# ---------------------------------------------------------------------------
AGE_PQ="age1pq1$(printf 'q%.0s' $(seq 1 120))"
AGE_CL="age1$(printf 'q%.0s' $(seq 1 58))"
AGE_PQ_ID="AGE-SECRET-KEY-PQ-1$(printf 'Q%.0s' $(seq 1 60))"

a1="$(pcb_tree)"; printf '#!/bin/sh\nage -r %s -o backup.age backup.tar\n' "$AGE_PQ" | pcb_put "$a1" scripts/backup.sh
assert "lesson 11: a post-quantum-only age recipient is not flagged" "$(pcb_has "$(pcb_full "$(pcb 367)" "$a1")" WARN "Asymmetric key wrapping")" "no"
rm -rf "$a1"

a2="$(pcb_tree)"; printf '#!/bin/sh\nage -r %s -o backup.age backup.tar\n' "$AGE_CL" | pcb_put "$a2" scripts/backup.sh
assert "a classical age recipient is still flagged" "$(pcb_has "$(pcb_full "$(pcb 367)" "$a2")" WARN "Asymmetric key wrapping")" "yes"
rm -rf "$a2"

a3="$(pcb_tree)"
printf '#!/bin/sh\nage -r %s -o backup.age backup.tar\n' "$AGE_CL" | pcb_put "$a3" scripts/backup.sh
printf '# recipients: %s\n' "$AGE_PQ" | pcb_put "$a3" scripts/pq-recipient.sh
assert "a classical age wrap is a pass when a post-quantum recipient is also present (the flag-day plan is under way)" \
  "$(pcb_has "$(pcb_full "$(pcb 367)" "$a3")" PASS "Asymmetric key wrapping")" "yes"
rm -rf "$a3"

a4="$(pcb_tree)"; printf '#!/bin/sh\nage -r %s -r %s -o backup.age backup.tar\n' "$AGE_PQ" "$AGE_CL" | pcb_put "$a4" scripts/backup.sh
assert "chapter 8 recipe 2: one command addressed to both a post-quantum and a classical recipient is flagged" \
  "$(pcb_has "$(pcb_full "$(pcb 367)" "$a4")" WARN "Mixed recipient kinds")" "yes"
rm -rf "$a4"

a5="$(pcb_tree)"; printf '#!/bin/sh\nage -r %s -r %s -o backup.age backup.tar\n' "$AGE_PQ" "$AGE_PQ" | pcb_put "$a5" scripts/backup.sh
assert "two post-quantum recipients on one command are not a mixed-kind finding" \
  "$(pcb_has "$(pcb_full "$(pcb 367)" "$a5")" WARN "Mixed recipient kinds")" "no"
rm -rf "$a5"

a6="$(pcb_tree)"
printf 'const crypto = require("crypto"); crypto.publicEncrypt(key, Buffer.from("x"));\n' | pcb_put "$a6" app/wrap.js
printf '#!/bin/sh\n# the recovery identity, generated with: age-keygen -pq\nexport ID=%s\n' "$AGE_PQ_ID" | pcb_put "$a6" scripts/recovery.sh
assert "an age post-quantum identity (AGE-SECRET-KEY-PQ-1) counts as a post-quantum KEM being present" \
  "$(pcb_has "$(pcb_full "$(pcb 367)" "$a6")" PASS "Asymmetric key wrapping")" "yes"
rm -rf "$a6"

# Pins older than 1.3.0 cannot create a post-quantum recipient.
age_pin_case() { # <expect yes|no> <file> <content>
  local d; d="$(pcb_tree)"; printf '%s\n' "$3" | pcb_put "$d" "$2"
  assert "tooling pin: $(printf '%s' "$3" | head -1 | cut -c1-70) -> flagged: $1" "$(pcb_has "$(pcb_full "$(pcb 367)" "$d")" WARN "Pinned tool")" "$1"
  rm -rf "$d"
}
age_pin_case yes Dockerfile                "ARG AGE_VERSION=1.2.1"
age_pin_case yes scripts/install.sh        'AGE_VERSION="v1.1.1"'
age_pin_case yes go.mod                    'require filippo.io/age v1.2.0'
age_pin_case yes scripts/get.sh            'curl -fsSL https://github.com/FiloSottile/age/releases/download/v1.0.0/age-v1.0.0-linux-amd64.tar.gz | tar xz'
age_pin_case no  Dockerfile                "ARG AGE_VERSION=1.3.0"
age_pin_case no  scripts/install.sh        'AGE_VERSION="v1.10.2"'
age_pin_case no  go.mod                    'require filippo.io/age v1.4.0'
age_pin_case no  Dockerfile                "ARG RAGE_VERSION=1.2.1"
age_pin_case no  Dockerfile                "ARG IMAGE_VERSION=1.2.1"

# The cookbook's own boundary table for the version rule (chapter 4, recipe 1): 1.2.1, 1.2, 1.0.0, 0.9.0 and 0.5 are
# flagged; 1.3.0, 1.3.1, 1.4.0, 1.20.0, 1.10.0 and 2.0.0 are not. Also its install forms.
for v in 1.2 1.0.0 0.9.0 0.5; do age_pin_case yes Dockerfile "ARG AGE_VERSION=$v"; done
for v in 1.3.1 1.4.0 1.20.0 1.10.0 2.0.0; do age_pin_case no Dockerfile "ARG AGE_VERSION=$v"; done
age_pin_case yes scripts/install.sh 'go install filippo.io/age/cmd/...@v1.1.1'
age_pin_case no  scripts/install.sh 'go install filippo.io/age/cmd/...@v1.3.0'
age_pin_case yes ci/vars.yml        'AGE-VERSION: 1.2.1'
age_pin_case yes go.mod             'filippo.io/age v1.2.1'
age_pin_case no  scripts/get.sh        'curl -fsSLO https://example.com/dl/package-v1.0.0.tar.gz'
age_pin_case yes scripts/get.sh        'curl -fsSLO https://example.com/dl/age-v1.2.1-linux-amd64.tar.gz'

# ---------------------------------------------------------------------------
# 3. What silently turns the hybrid off (chapter 5, lesson 9).
# ---------------------------------------------------------------------------
hy_case() { # <expect yes|no> <status> <label fragment> <file> <content> [<file2> <content2>]
  local d; d="$(pcb_tree)"; printf '%s\n' "$5" | pcb_put "$d" "$4"
  [[ -n "${6:-}" ]] && printf '%s\n' "$7" | pcb_put "$d" "$6"
  assert "hybrid off: $(printf '%s' "$5" | head -1 | cut -c1-60) -> $3: $1" "$(pcb_has "$(pcb_full "$(pcb 362)" "$d")" "$2" "$3")" "$1"
  rm -rf "$d"
}
GO_TLS='package main
import "crypto/tls"
var _ = tls.Config{}'
hy_case yes WARN "Runtime switches" Dockerfile        'ENV GODEBUG=tlsmlkem=0'                      main.go "$GO_TLS"
hy_case yes WARN "Runtime switches" Dockerfile        'ENV GODEBUG=tlssecpmlkem=0'                  main.go "$GO_TLS"
hy_case yes WARN "Runtime switches" k8s/deploy.yaml   '        - name: GODEBUG
          value: "http2debug=1,tlsmlkem=0"'                 main.go "$GO_TLS"
hy_case yes WARN "Runtime switches" main.go           '//go:debug tlsmlkem=0
package main
import "crypto/tls"
var _ = tls.Config{}'
hy_case yes WARN "Runtime switches" go.mod            'module x
godebug tlsmlkem=0'                                          main.go "$GO_TLS"
hy_case no  WARN "Runtime switches" Dockerfile        'ENV GODEBUG=http2debug=1'                    main.go "$GO_TLS"
hy_case no  WARN "Runtime switches" Dockerfile        'ENV GODEBUG=tlsmlkem=1'                      main.go "$GO_TLS"
hy_case no  WARN "Runtime switches" notes.md          'Setting GODEBUG=tlsmlkem=0 turns the hybrid off; never do this.' main.go "$GO_TLS"

RS_CODE='fn main() { let _c = rustls::ClientConfig::builder(); }'
hy_case yes WARN "Provider without a post-quantum group" Cargo.toml '[dependencies]
rustls = { version = "0.23", default-features = false, features = ["ring", "std"] }' src/main.rs "$RS_CODE"
hy_case yes WARN "Provider without a post-quantum group" src/main.rs 'fn main() { let p = rustls::crypto::ring::default_provider(); }'
hy_case yes WARN "Provider without a post-quantum group" src/main.rs 'use rustls::crypto::{ring, CryptoProvider};
fn p() -> CryptoProvider { CryptoProvider { kx_groups: vec![rustls::crypto::ring::kx_group::X25519], ..ring::default_provider() } }'
hy_case yes WARN "Provider without a post-quantum group" src/provider.rs 'fn p() { let _ = CryptoProvider { kx_groups: vec![&X25519, &SECP256R1], cipher_suites: vec![] }; }'
hy_case no  WARN "Provider without a post-quantum group" Cargo.toml '[dependencies]
rustls = { version = "0.23", features = ["aws-lc-rs"] }' src/main.rs "$RS_CODE"
hy_case no  WARN "Provider without a post-quantum group" Cargo.toml '[dependencies]
rustls = "0.23"' src/main.rs "$RS_CODE"
hy_case no  WARN "Provider without a post-quantum group" src/main.rs 'fn main() { let p = rustls::crypto::aws_lc_rs::default_provider(); }'
hy_case no  WARN "Provider without a post-quantum group" src/provider.rs 'fn p() { let _ = CryptoProvider { kx_groups: vec![&X25519MLKEM768, &X25519], cipher_suites: vec![] }; }'
hy_case no  WARN "Provider without a post-quantum group" Cargo.toml '[dependencies]
ring = "0.17"' src/main.rs 'fn main() { let _ = ring::digest::digest(&ring::digest::SHA256, b"x"); }'

hy_case yes WARN "Classical-only key-exchange groups" tls.c 'void f(SSL_CTX *c) { SSL_CTX_set1_groups_list(c, "X25519:P-256"); }'
hy_case yes WARN "Classical-only key-exchange groups" tls.c 'void f(SSL *s) { SSL_set1_groups_list(s, "P-256:P-384"); }'
hy_case no  WARN "Classical-only key-exchange groups" tls.c 'void f(SSL_CTX *c) { SSL_CTX_set1_groups_list(c, "X25519MLKEM768:X25519"); }'

# P-362 must not skip a tree whose only TLS signal is a hybrid-off switch.
sk="$(pcb_tree)"; printf 'ENV GODEBUG=tlsmlkem=0\n' | pcb_put "$sk" Dockerfile
assert "a runtime switch alone is enough for P-362 to run (not SKIP)" "$(pcb_has "$(pcb_full "$(pcb 362)" "$sk")" SKIP "TLS hybrid-KEM compatibility")" "no"
rm -rf "$sk"

# OpenSSH (chapter 5): a client configuration that puts a classical group first negotiates it.
ssh_case() { # <expect yes|no> <content>
  local d; d="$(pcb_tree)"; printf '%s\n' "$2" | pcb_put "$d" config/ssh_config
  assert "ssh: $(printf '%s' "$2" | head -1 | cut -c1-70) -> classical-first flagged: $1" "$(pcb_has "$(pcb_full "$(pcb 363)" "$d")" WARN "")" "$1"
  rm -rf "$d"
}
ssh_case yes 'Host *
  KexAlgorithms curve25519-sha256,mlkem768x25519-sha256'
ssh_case no  'Host *
  KexAlgorithms mlkem768x25519-sha256,curve25519-sha256'

# A leading - removes algorithms from the default list, and the default list is where the hybrid comes from: removing
# it (by name or by a glob that matches it) leaves a classical group to be negotiated. + and ^ only add or prepend.
ssh_remove_case() { # <expect yes|no> <KexAlgorithms value>
  local d; d="$(pcb_tree)"; printf 'Host *\n  KexAlgorithms %s\n' "$2" | pcb_put "$d" config/ssh_config
  local out; out="$(pcb_full "$(pcb 363)" "$d")"
  assert "ssh: KexAlgorithms $2 -> hybrid removed flagged: $1" "$(pcb_has "$out" WARN "hybrid removed")" "$1"
  [[ "$1" == yes ]] && assert "ssh: KexAlgorithms $2 -> never a PASS for the key exchange" "$(pcb_has "$out" PASS "SSH key exchange")" "no"
  rm -rf "$d"
}
ssh_remove_case yes '-mlkem768x25519-sha256'
ssh_remove_case yes '-sntrup761*'
ssh_remove_case yes '-mlkem*,sntrup*'
ssh_remove_case yes '-*25519*'
ssh_remove_case yes '-sntrup761x25519-sha512@openssh.com'
ssh_remove_case no  '-diffie-hellman-group1-sha1'
ssh_remove_case no  '-ecdh-sha2-nistp256,diffie-hellman-group14-sha1'
ssh_remove_case no  '+diffie-hellman-group14-sha256'
ssh_remove_case no  '^mlkem768x25519-sha256'
ssh_remove_case yes '"-mlkem768x25519-sha256"'
ssh_remove_case yes "'-mlkem*'"
ssh_remove_case no  '"-diffie-hellman-group1-sha1"'

# ^ prepends, so the first listed algorithm decides: ^curve25519-sha256 puts a classical group before the default hybrid.
ssh_case yes 'Host *
  KexAlgorithms ^curve25519-sha256'
ssh_case yes 'Host *
  KexAlgorithms "^curve25519-sha256,mlkem768x25519-sha256"'
ssh_case no  'Host *
  KexAlgorithms ^mlkem768x25519-sha256,curve25519-sha256'
ssh_case no  'Host *
  KexAlgorithms +curve25519-sha256'

# A value with regex metacharacters must neither crash the classifier nor hide the line after it: a failed parse reads
# as an empty result, and an empty result reads as a pass.
meta_case() { # <first value>
  local d out; d="$(pcb_tree)"
  printf 'Host a\n  KexAlgorithms %s\nHost b\n  KexAlgorithms -mlkem*\n' "$1" | pcb_put "$d" config/ssh_config
  out="$(pcb_full "$(pcb 363)" "$d")"
  assert "ssh: a KexAlgorithms value of $1 does not hide the removal on the next line" "$(pcb_has "$out" WARN "hybrid removed")" "yes"
  assert "ssh: a KexAlgorithms value of $1 is never a PASS" "$(pcb_has "$out" PASS "SSH key exchange")" "no"
  rm -rf "$d"
}
meta_case '-['
meta_case '-(foo'
meta_case '-a+b|c'
meta_case '-\'

# A hostile pattern must not stall the scanner: a recursive glob matcher backtracks exponentially on many stars, and the
# pattern comes from the scanned repository. Both lines below must be classified within a few seconds.
pcb_timed() { # <seconds> <outfile> <check> <dir>: run the check, kill the classifier if it overruns; 0 = finished
  ( pcb_full "$3" "$4" > "$2" ) & local pid=$! t=0
  while kill -0 "$pid" 2>/dev/null; do
    sleep 1; t=$((t + 1))
    if [[ $t -ge $1 ]]; then pkill -f 'function gm' 2>/dev/null; kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; return 1; fi
  done
  wait "$pid" 2>/dev/null; return 0
}
star_case() { # <expect removed yes|no> <pattern>
  local d o; d="$(pcb_tree)"; o="$(mktemp)"
  printf 'Host *\n  KexAlgorithms -%s\n' "$2" | pcb_put "$d" config/ssh_config
  if pcb_timed 20 "$o" "$(pcb 363)" "$d"; then fin=yes; else fin=no; fi
  assert "ssh: a pattern with many stars is classified within 20 seconds ($(printf '%s' "$2" | cut -c1-40)...)" "$fin" "yes"
  assert "ssh: ... and a pattern that matches the hybrid is a removal: $1" "$(pcb_has "$(cat "$o")" WARN "hybrid removed")" "$1"
  rm -rf "$d" "$o"
}
star_case no  'a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b'
star_case no  '*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?x'
star_case yes '*m*l*k*e*m*7*6*8*x*2*5*5*1*9*-*s*h*a*2*5*6*'

# A classifier that fails to run must say so, never pass.
real_awk="$(command -v awk)"
shim="$(pcb_tree)"; printf '#!/bin/sh\ncase "$*" in *kexalgorithms*) exit 2;; esac\nexec %s "$@"\n' "$real_awk" > "$shim/awk"; chmod +x "$shim/awk"
fd="$(pcb_tree)"; printf 'Host *\n  KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n' | pcb_put "$fd" config/ssh_config
fo="$( ( PATH="$shim:$PATH"; export PATH; pcb_full "$(pcb 363)" "$fd" ) )"
assert "ssh: a failing classifier is a WARN that says so, never a PASS for the key exchange" "$(pcb_has "$fo" PASS "SSH key exchange")" "no"
assert "ssh: a failing classifier reports that it could not classify" "$(printf '%s\n' "$fo" | grep -c 'could not classify' | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes"
rm -rf "$shim" "$fd"

# ssh-keygen (chapter 4, "where cryptography hides": CI workflows, Makefiles and deploy scripts). OpenSSH has no
# post-quantum signature key type yet, so every generated key is a forgery-class exposure; fingerprinting and
# known_hosts maintenance are not key generation.
sshgen_case() { # <expect yes|no> <file> <content>
  local d; d="$(pcb_tree)"; printf '%s\n' "$3" | pcb_put "$d" "$2"
  assert "ssh-keygen: $(printf '%s' "$3" | head -1 | cut -c1-60) -> flagged: $1" "$(pcb_has "$(pcb_full "$(pcb 363)" "$d")" WARN "SSH key generation")" "$1"
  rm -rf "$d"
}
sshgen_case yes scripts/provision.sh        'ssh-keygen -t rsa -b 4096 -f deploy_key -N ""'
sshgen_case yes scripts/provision.sh        'ssh-keygen -t ed25519 -C ci -f key'
sshgen_case yes .github/workflows/ci.yml   '      - run: ssh-keygen -f key -t ecdsa -b 521'
sshgen_case yes Makefile                    'keys:
	ssh-keygen -t dsa -f host_key'
sshgen_case no  scripts/provision.sh        'ssh-keygen -l -f deploy_key.pub'
sshgen_case no  scripts/provision.sh        'ssh-keygen -R example.com'
sshgen_case no  scripts/provision.sh        'ssh-keygen -y -f deploy_key'
sshgen_case no  scripts/provision.sh        '# ssh-keygen -t ed25519 would go here'

# Lesson 2: a hybrid is only as good as its combiner. Hashing only the two shared secrets round-trips and binds
# nothing; the published construction (X-Wing, or HPKE) binds the ciphertexts and the public key as well.
comb_case() { # <expect yes|no> <file> <content>
  local d; d="$(pcb_tree)"; printf '%s\n' "$3" | pcb_put "$d" "$2"
  assert "combiner: $(printf '%s' "$3" | grep -m1 -E 'import|package|use ' | cut -c1-50) ($2) -> flagged: $1" "$(pcb_has "$(pcb_full "$(pcb 373)" "$d")" WARN "Hand-written hybrid combiner")" "$1"
  rm -rf "$d"
}
comb_case yes app/hybrid.py 'import hashlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import oqs
def combine(ss_x25519, ss_mlkem):
    return hashlib.sha256(ss_x25519 + ss_mlkem).digest()'
comb_case yes app/hybrid.go 'package app
import ("crypto/ecdh"; "crypto/sha256"; "crypto/mlkem")
func combine(a, b []byte) [32]byte { h := sha256.New(); h.Write(a); h.Write(b); var o [32]byte; copy(o[:], h.Sum(nil)); _ = ecdh.X25519; _ = mlkem.NewDecapsulationKey768; return o }'
comb_case no  app/hybrid.py 'import hashlib
from xwing import encapsulate
# X-Wing binds the ciphertexts and public key; x25519 and ML-KEM-768 live inside the crate
def seal(pk, m): ct, ss = encapsulate(pk); return hashlib.sha256(ss + m).digest()'
comb_case no  app/hpke.py 'import hashlib
import hpke  # hybrid KEM from the HPKE hybrid draft: x25519 + mlkem768
def k(ss): return hashlib.sha256(ss).digest()'
comb_case no  deploy/tls.yaml 'tls:
  groups: X25519MLKEM768:X25519
  hash: sha256'
comb_case no  app/pqonly.py 'import hashlib
import oqs
def k(ss_mlkem): return hashlib.sha256(ss_mlkem).digest()  # ML-KEM only, no classical half'
comb_case no  app/classic.py 'import hashlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
def k(ss): return hashlib.sha256(ss).digest()'

# ---------------------------------------------------------------------------
# 4. The clock (chapter 1). IR 8547 was finalised on 2026-10-27: deprecation after 2030, disallowance after 2035.
# ---------------------------------------------------------------------------
assert "docs/pqc-coverage.md no longer calls IR 8547 a draft" "$(grep -c '8547[^.]*(draft)' "$pcb_docs" | tr -d ' ')" "0"
assert "docs/pqc-coverage.md says IR 8547 is final" "$(grep -c 'IR 8547 is final\|IR 8547 (final)\|final IR 8547' "$pcb_docs" | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes"
pcb_draft="$(grep -l '8547[^.]*(draft)\|8547 draft' "$PCB_CHECKS"/*.sh 2>/dev/null | tr '\n' ' ')"
assert "no check's origin metadata calls IR 8547 a draft" "${pcb_draft:-none}" "none"
assert "docs still describe FIPS 206 (FN-DSA) as a draft, as the cookbook reads it" "$(grep -c 'FIPS 206' "$pcb_docs" | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes"
