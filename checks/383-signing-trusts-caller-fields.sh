#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-383
name: Signing Decision Trusts Caller-Asserted Fields
description: Finds signing code that decides whether to sign from approval, risk or limit fields supplied by the request or the calling host (risk score, approved flag, KYC result, whitelist flag, override). A caller that can set those fields can make the signer sign. Bitget's 2026 theft is the model: attackers who held a host on the wallet tier forged risk-control fields, so Bitget's own signer signed, and no key was stolen.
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
frameworks: CCSS:9.0, NIST-CSF:2.0:PR.AA, ISO-27001:2022:8.3, SOC2:TSC-2017:CC6.1
cwe: 807
tags: incident-2026,custody-signing
false_positive_rate: high
performance_class: fast
origin: Bitget, 2026-09-24, about $352M initially (interim reports): zero-days in two third-party security appliances gave a 24-day dwell and malware on the wallet job server, and a custom tool forged risk-control fields so the signer signed (BleepingComputer and Halborn, citing Mandiant and SlowMist interim findings; reported).
PRESTON_META

echo "P-383: Signing Decision Trusts Caller-Asserted Fields"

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

# A caller-supplied field is read straight off the request (req.risk, body["approved"]) or through the accessor a web framework
# puts in between (req.json.get("risk_score"), request.get_json().get(...), request.POST.get(...)). The second form is an
# approval, approver, signer or device record that declares its own device class: an approval in a request is only data
# the application assembled, and the class must come from the enrolment, never from the request.
TRUST_RE='(req|request|body|payload|params|headers?|event|msg|message)(\.(get_)?(json|data|form|args|query|POST|GET|values)(\(\))?)?(\.get\(|\.|\[)[[:space:]]*["'"'"']?(risk[A-Za-z_]*|approved|isApproved|approval[A-Za-z_]*|kyc[A-Za-z_]*|amlPassed|aml_passed|whitelisted|isWhitelisted|skip[A-Za-z_]*|bypass[A-Za-z_]*|override[A-Za-z_]*|limit[A-Za-z_]*)|(approvals?|approver|signer|device|attestation)[A-Za-z_]*(\[[0-9a-z_]*\])?(\.|\[)[[:space:]]*["'"'"']?(device_?class|deviceClass|device_?type|deviceKind|is_?hardware|hardware[A-Za-z_]*|hw_?backed)'
SIGN_RE='\.sign\(|signTransaction|signMessage|sign_transaction|keysign|signatureFor|createSignature'

signers="$(_pq_files -i "$SIGN_RE" "${_PQ_CODE[@]}")"
bad=""
total=0
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  total=$((total + 1))
  hit="$(grep -HniE "$TRUST_RE" "$f" 2>/dev/null | head -3)"
  [[ -n "$hit" ]] && bad="${bad}${hit}"$'\n'
done <<< "$signers"
bad="$(printf '%s' "$bad" | grep -v '^$' || true)"
if [[ "$total" -eq 0 ]]; then
  record "SKIP" "P-383 Signing decision inputs" "No signing code found"
elif [[ -n "$bad" ]]; then
  n=$(printf '%s\n' "$bad" | wc -l | tr -d ' ')
  record "WARN" "P-383 Signing decision inputs" "$n place(s) in signing code read approval, risk or limit fields from the request itself: a caller that controls them controls the decision to sign" "$(printf '%s\n' "$bad" | _pq_show)"
else
  record "PASS" "P-383 Signing decision inputs" "$total signing file(s); none read approval or risk fields from the request"
fi
