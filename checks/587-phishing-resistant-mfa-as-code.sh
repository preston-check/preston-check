#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-587
name: Phishing-Resistant MFA as Code
description: Reads identity-provider policy written as code (Okta, Entra ID conditional access and authentication strengths, Auth0 Guardian) and reports where a phished or voice-socially-engineered factor is enough. Flags policy rules with mfa_required = false, a never prompt, a 1FA factor mode, a disabled conditional-access policy or Guardian policy never; authentication strengths and Okta MFA policies for administrators or payment users that accept SMS, voice, email or push; conditional-access policies for privileged roles satisfied by any MFA method; and identity-provider code that contains no phishing-resistant authenticator (WebAuthn, FIDO2, passkey, Windows Hello, certificate) at all. P-415, P-472, P-544 and P-02 look for MFA in application code and do not read identity-provider policy.
category: infra-scan
severity: high
languages: any
min_tier: free
runtime_class: static-grep
evidence_required: false
version: 1.0.0
added_in: 1.9.0
author_name: Preston-Check Maintainers
author_github: prestoncheck
frameworks: PCI-DSS:4.0:8.4.2, PCI-DSS:4.0:8.5.1, SOC2:TSC-2017:CC6.1, ISO-27001:2022:8.5, NIST-CSF:2.0:PR.AA, NYDFS:23NYCRR500:500.12, DORA:Art.9, CIS-v8:6.5
cwe: 308, 287
tags: incident-2026,fintech-cloud-api
false_positive_rate: medium
performance_class: fast
origin: The Jack Henry vishing campaign of 31 August 2026, in which the company stated that fewer than 10 of its more than 7,200 clients were affected and Okta is reported to have linked the campaign to ShinyHunters-associated actors; the actor link is reported, not confirmed here.
PRESTON_META

echo "P-587: Phishing-Resistant MFA as Code"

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

# Identity-provider resources are read one top-level block at a time. Output lines are tagged:
# H (a policy block, so the check applies), W (the block names a phishing-resistant authenticator),
# A (MFA off or never prompted), B (a weak factor accepted for privileged or payment users),
# C (a conditional-access policy for privileged roles satisfied by any MFA method).
AWK_IDP='
function done(   i, s, ctx, ph, hasmfa, hasstr, inl) {
  if (ty == "") return
  ctx = 0; ph = 0; hasmfa = 0; hasstr = 0; inl = 0
  B[m + 1] = ""
  for (i = 1; i <= m; i++) {
    s = tolower(B[i])
    if (s ~ CTX) ctx = 1
    if (s ~ PHISH) ph = 1
    if (s ~ /built_in_controls/ && s ~ /"mfa"/) hasmfa = 1
    if (s ~ /authentication_strength/) hasstr = 1
  }
  print "H " F ":" cl
  if (ph) print "W " F
  for (i = 1; i <= m; i++) {
    s = tolower(B[i])
    if (s ~ /mfa_required[ \t]*=[ \t]*false|mfa_prompt[ \t]*=[ \t]*"never"|factor_mode[ \t]*=[ \t]*"1fa"/) print "A " F ":" (cl + i - 1)
    if (ty == "auth0_guardian" && s ~ /^[ \t]*policy[ \t]*=[ \t]*"never"/) print "A " F ":" (cl + i - 1)
    if (ty == "azuread_conditional_access_policy" && s ~ /^[ \t]*state[ \t]*=[ \t]*"disabled"/) print "A " F ":" (cl + i - 1)
    if (ty == "azuread_authentication_strength_policy") {
      if (s ~ /allowed_combinations/) inl = 1
      if (inl && s ~ /(sms|voice|email|push)/) print "B " F ":" (cl + i - 1)
      if (inl && s ~ /\]/) inl = 0
    }
    if ((ty == "okta_policy_mfa" || ty == "okta_policy_rule_mfa") && ctx && s ~ /(^|[^a-z_])(okta_sms|okta_call|okta_email|okta_push|phone_number|sms|voice|call)[ \t]*=/ && s !~ /not_allowed|=[ \t]*false/ && tolower(B[i + 1]) !~ /not_allowed/) print "B " F ":" (cl + i - 1)
  }
  if (ty == "azuread_conditional_access_policy" && hasmfa && !hasstr && ctx) print "C " F ":" cl
  ty = ""; m = 0
}
FNR == 1 { done(); F = FILENAME }
/^(resource|module|data|variable|output|locals|provider|terraform)[ \t{]/ || /^}/ {
  done()
  if ($0 ~ /^resource[ \t]+"(okta_(policy|app_signon|authenticator)[a-z_]*|azuread_conditional_access_policy|azuread_authentication_strength_policy|auth0_guardian)"/) {
    ty = $0; sub(/^resource[ \t]+"/, "", ty); sub(/".*$/, "", ty); cl = FNR; m = 0
    B[++m] = $0
  }
  next
}
{ if (ty != "") B[++m] = $0 }
END { done() }
BEGIN {
  CTX = "admin|privileged|payment|finance|treasury|payout|cash|included_roles|operator|superuser"
  PHISH = "webauthn|fido2?|passkey|authenticationstrength|authentication_strength_policy_id|phishing_?resistant|windowshello|x509certificatemultifactor|fido_webauthn|yubikey"
}
'

idp_files="$(_pq_files -i 'okta_|azuread_conditional_access_policy|azuread_authentication_strength_policy|auth0_guardian' "${_PQ_CONF[@]}")"
if [[ -z "$idp_files" ]]; then
  record "SKIP" "P-587 Phishing-resistant MFA" "No Okta, Entra ID conditional-access or Auth0 policy code found"
else
  idp_out=""; _fin_awk idp_out "$idp_files" "$AWK_IDP"
  if ! grep -q '^H ' <<< "$idp_out"; then
    if [[ "$_FIN_SITE_OK" -eq 1 ]]; then
      record "SKIP" "P-587 Phishing-resistant MFA" "No Okta, Entra ID conditional-access or Auth0 policy code found"
    fi
  else
    off_hits="$(printf '%s\n' "$idp_out" | sed -n 's/^A //p')"
    weak_hits="$(printf '%s\n' "$idp_out" | sed -n -e 's/^B //p' -e 's/^C //p')"
    if [[ -n "$off_hits" ]]; then
      cnt=$(printf '%s\n' "$off_hits" | wc -l | tr -d ' ')
      record "WARN" "P-587 MFA off in IdP policy" "$cnt identity-provider rule(s) turn MFA off or never prompt for it (mfa_required = false, mfa_prompt NEVER, 1FA, a disabled policy, Guardian policy never)" "$(printf '%s\n' "$off_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
      record "PASS" "P-587 MFA off in IdP policy" "No identity-provider rule turns MFA off"
    fi
    if [[ -n "$weak_hits" ]]; then
      cnt=$(printf '%s\n' "$weak_hits" | wc -l | tr -d ' ')
      record "WARN" "P-587 Weak factors sufficient" "$cnt identity-provider policy(ies) accept SMS, voice, email or push, or any MFA method, for administrators or payment users" "$(printf '%s\n' "$weak_hits" | _pq_show)"
    elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
      record "PASS" "P-587 Weak factors sufficient" "No identity-provider policy accepts SMS, voice, email or push as sufficient for privileged or payment users"
    fi
    if grep -q '^W ' <<< "$idp_out"; then
      record "PASS" "P-587 Phishing-resistant authenticator" "Identity-provider code names a phishing-resistant authenticator (WebAuthn, FIDO2, passkey, authentication strength)"
    elif [[ "$_FIN_SITE_OK" -eq 1 ]]; then
      pol_hits="$(printf '%s\n' "$idp_out" | sed -n 's/^H //p')"
      cnt=$(printf '%s\n' "$pol_hits" | wc -l | tr -d ' ')
      record "WARN" "P-587 Phishing-resistant authenticator" "$cnt identity-provider policy(ies) and no WebAuthn, FIDO2, passkey or authentication-strength requirement anywhere: every factor in use can be phished or talked out of a help desk" "$(printf '%s\n' "$pol_hits" | _pq_show)"
    fi
  fi
fi

_fin_parse_report "P-587"
