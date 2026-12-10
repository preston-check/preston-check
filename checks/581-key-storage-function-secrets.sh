#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-581
name: Encryption Keys Beside Ciphertext and Secrets in Function Environments
description: Finds data keys stored next to the data they protect and secrets handed to serverless functions as plain environment variables. Reports a column, field or file that defines an encryption, data or wrapped key beside encrypted fields with no KMS, HSM or key-vault reference in the same file; a key file that sits in the same directory as a dump, backup or encrypted blob; and SECRET, TOKEN, PASSWORD or KEY variables in Lambda, Cloud Functions and Azure Functions environment blocks, which anyone able to read the function configuration can read.
category: code-scan
severity: high
languages: any
min_tier: free
runtime_class: static-grep
evidence_required: false
version: 1.0.0
added_in: 1.9.0
author_name: Preston-Check Maintainers
author_github: prestoncheck
frameworks: PCI-DSS:4.0:3.6.1.2, PCI-DSS:4.0:8.6.2, SOC2:TSC-2017:CC6.1, ISO-27001:2022:8.24, ISO-27001:2022:5.17, NIST-CSF:2.0:PR.DS, DORA:Art.9, CIS-v8:3.11
cwe: 312, 526
tags: incident-2026,fintech-cloud-api
false_positive_rate: medium
performance_class: fast
origin: Reported in November 2026 by SecurityAffairs and SOCRadar, payment-processor intrusions attributed to AI-driven attack agents left one database's encryption keys recoverable, and the October 2026 Qubole cloud incident reported by Wiz involved reading secrets out of Lambda environment variables; neither source is a post-mortem.
PRESTON_META

echo "P-581: Encryption Keys Beside Ciphertext and Secrets in Function Environments"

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

# --- Keys defined beside ciphertext, with no KMS/HSM/key-vault reference in the same file ---
# A field or column definition is a name followed by a type or a column constructor, so a function
# parameter called encryptionKey does not count. Envelope encryption (a wrapped data key beside the
# ciphertext, protected by a KMS key) is the correct pattern and carries a KMS reference.
AWK_KEYS='
function isdef(s, nm) {
  if (s ~ ("^[ \t]*[`\"\047]?" nm "[`\"\047]?[ \t]+(varchar|char|text|bytea|blob|binary|varbinary|longtext|mediumtext|json|jsonb|bytes|string|buffer)([^a-z0-9_]|$)")) return 1
  if (s ~ ("^[ \t]*[`\"\047]?" nm "[`\"\047]?[ \t]*=[ \t]*(column|mapped_column|db[.]column|sa[.]column|sqlalchemy[.]column|models[.][a-z]*field|field[(])")) return 1
  if (s ~ ("(^|[^a-z0-9_])" nm "[?]?:[ \t]*(string|buffer|uint8array|bytes)[ \t]*;?[ \t]*$")) return 1
  if (s ~ ("(string|byte\\[\\]|bytes)[ \t]+" nm "[ \t]*(;|=)")) return 1
  if (s ~ ("^[ \t]*\"" nm "\"[ \t]*:[ \t]*\"[a-z0-9+/=_-]+\"")) return 1
  return 0
}
function flush() {
  if (cflag) print "@surface"
  if (kline && cflag && !kms) print F ":" kline
  kline = 0; cflag = 0; kms = 0
}
BEGIN {
  KEYNM = "(encryption_?key|enc_?key|data_?key|data_?encryption_?key|wrapped_?key|wrapped_?dek|dek|aes_?key|cipher_?key)"
  CIPNM = "(encrypted[a-z0-9_]*|[a-z0-9_]*ciphertext|[a-z0-9_]+_enc)"
  KMSRE = "kms|hsm|key_?vault|hashicorp|secrets_?manager|key_?arn|keyring|cmk|tink|envelope"
}
FNR == 1 { if (F != "") flush(); F = FILENAME }
{
  s = tolower($0)
  if (!kline && isdef(s, KEYNM)) kline = FNR
  if (isdef(s, CIPNM)) cflag = 1
  if (s ~ KMSRE) kms = 1
}
END { if (F != "") flush() }
'

# --- A key file in the same directory as a dump, backup or encrypted blob ---
AWK_BESIDE='
{
  r = $0; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1)
  if (r ~ ENVIRON["SKIP"]) next
  d = $0; sub(/\/[^\/]*$/, "", d); b = $0; sub(/^.*\//, "", b)
  if (b ~ /[.](key|keyfile|dek)$/ || b ~ /^(data_key|wrapped_key|encryption_key)/ || b == "master.key") { if (!(d in K)) K[d] = $0 }
  else D[d] = 1
}
END {
  for (d in D) { any = 1; if (d in K) print K[d] ":1" }
  if (any) print "@surface"
}
'

# --- Secrets in serverless function environments ---
# Inside an environment, variables, environment_variables or app_settings block, a name containing
# SECRET, TOKEN, PASSWORD or KEY is reported unless it is clearly a pointer (an ARN, name, id or path)
# or a non-secret key (partition, sort, public, KMS key id).
AWK_ENV='
function ind(s,  m) { m = s; sub(/[^ \t].*$/, "", m); return length(m) }
FNR == 1 { inb = 0 }
$0 ~ /^[ \t]*$/ { next }
{
  w = ind($0)
  if (inb && w <= bi) inb = 0
  if (!inb && tolower($0) ~ /^[ \t]*["\047]?(environment|environment_variables|variables|app_settings)["\047]?[ \t]*[:=]?[ \t]*[{]?[ \t]*,?[ \t]*$/) { inb = 1; bi = w; next }
  if (inb) {
    t = $0; sub(/^[ \t]*-?[ \t]*["\047]?/, "", t); nm = t; sub(/["\047]?[ \t]*[:=].*$/, "", nm)
    if (nm !~ /^[A-Za-z_][A-Za-z0-9_]*$/ || nm == t) next
    u = toupper(nm)
    if (u !~ /SECRET|TOKEN|PASSWORD|PASSWD|KEY|CREDENTIAL/) next
    if (u ~ /(^|_)(ARN|NAME|ID|PATH|PARAM|PARAMETER|LOCATION|URI|URL|REGION|PREFIX|SUFFIX)$/) next
    if (u ~ /(PUBLIC|PARTITION|SORT|PRIMARY|HASH|RANGE|CACHE|S3|OBJECT|INDEX)_?KEY|KEY_(ARN|ID|NAME|PATH|PREFIX|SUFFIX)/) next
    print FILENAME ":" FNR
  }
}
'

SCHEMA_RE='encrypted|ciphertext|_enc([^A-Za-z0-9]|$)'
FUNC_CTX='aws_lambda_function|AWS::Lambda::Function|AWS::Serverless::Function|google_cloudfunctions2?_function|azurerm_(linux_|windows_)?function_app|Microsoft\.Web/sites|^functions:'

enc_files="$(_pq_files -i "$SCHEMA_RE" "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" --include='*.prisma' --include='*.graphql')"
if [[ -z "$enc_files" ]]; then
  record "SKIP" "P-581 Keys stored beside ciphertext" "No encrypted field definitions found"
else
  key_out=""; _fin_awk key_out "$enc_files" "$AWK_KEYS"
  key_hits="$(printf '%s\n' "$key_out" | grep -v '^@' | sed '/^$/d')"
  if [[ -n "$key_hits" ]]; then
    cnt=$(printf '%s\n' "$key_hits" | wc -l | tr -d ' ')
    record "WARN" "P-581 Keys stored beside ciphertext" "$cnt schema or model file(s) define an encryption, data or wrapped key beside encrypted fields with no KMS, HSM or key-vault reference in the same file" "$(printf '%s\n' "$key_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 0 ]]; then
    :
  elif grep -q '^@surface' <<< "$key_out"; then
    record "PASS" "P-581 Keys stored beside ciphertext" "No key column or field is defined beside encrypted fields without a KMS reference"
  else
    record "SKIP" "P-581 Keys stored beside ciphertext" "No encrypted field definitions found"
  fi
fi

beside_out="$(
  prune=()
  for a in "${_PQ_XD[@]}"; do prune+=(-name "${a#--exclude-dir=}" -prune -o); done
  find "$SRC" -mindepth 1 "${prune[@]}" -type f \( -name '*.key' -o -name '*.keyfile' -o -name '*.dek' -o -name 'data_key*' -o -name 'wrapped_key*' -o -name 'encryption_key*' -o -name '*.dump' -o -name '*.sql.gz' -o -name '*.bak' -o -name '*.backup' -o -name '*.enc' -o -name '*.encrypted' -o -name '*.gpg' \) -print 2>/dev/null \
    | SKIP="$_PQ_SKIP" PFX="$SRC/" LC_ALL=C awk "$AWK_BESIDE" 2>/dev/null
  printf '@awk-status %s\n' "${PIPESTATUS[1]}"
)"
_FIN_SITE_OK=1
[[ "$(sed -n 's/^@awk-status //p' <<< "$beside_out")" == "0" ]] || _fin_note_fail "$SRC"
beside_hits="$(printf '%s\n' "$beside_out" | grep -v '^@' | sed '/^$/d')"
if [[ -n "$beside_hits" ]]; then
  cnt=$(printf '%s\n' "$beside_hits" | wc -l | tr -d ' ')
  record "WARN" "P-581 Key file beside encrypted data" "$cnt key file(s) sit in the same directory as a dump, backup or encrypted blob they decrypt" "$(printf '%s\n' "$beside_hits" | _pq_show)"
elif [[ "$_FIN_SITE_OK" -eq 0 ]]; then
  :
elif grep -q '^@surface' <<< "$beside_out"; then
  record "PASS" "P-581 Key file beside encrypted data" "No key file shares a directory with a dump, backup or encrypted blob"
else
  record "SKIP" "P-581 Key file beside encrypted data" "No dump, backup or encrypted blob found"
fi

fn_files="$(_pq_files "$FUNC_CTX" "${_PQ_CONF[@]}")"
if [[ -z "$fn_files" ]]; then
  record "SKIP" "P-581 Secrets in function environments" "No Lambda, Cloud Functions or Azure Functions definitions found"
else
  _fin_awk env_hits "$fn_files" "$AWK_ENV"
  if [[ -n "$env_hits" ]]; then
    cnt=$(printf '%s\n' "$env_hits" | wc -l | tr -d ' ')
    record "WARN" "P-581 Secrets in function environments" "$cnt SECRET, TOKEN, PASSWORD or KEY variable(s) in a function environment, readable by anyone who can read the function configuration" "$(printf '%s\n' "$env_hits" | _pq_show)"
  elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
    record "PASS" "P-581 Secrets in function environments" "No secret-named variable is set in a function environment block"
  fi
fi

_fin_parse_report "P-581"
