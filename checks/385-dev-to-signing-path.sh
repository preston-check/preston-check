#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-385
name: Deploy Path Into the Signing Environment
description: Finds CI, IaC and deploy scripts that push to signing, custody or wallet workloads using static credentials (kubeconfig, deploy tokens, long-lived cloud keys) or with no approval gate. At Binance the attacker took a deploy token with container-deployment permission, deployed a container into the signing environment and ran the script that began the theft. A developer endpoint should not hold a credential that can put code next to a signer.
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
frameworks: CCSS:9.0, NIST-CSF:2.0:PR.AA, SLSA:Build-L3, ISO-27001:2022:8.31, SOC2:TSC-2017:CC8.1
cwe: 522
tags: incident-2026,binance-2026,custody-signing,supply-chain-ci
false_positive_rate: medium
performance_class: fast
origin: Binance, 2026-10-29, about $6.3 billion across ten chains, attributed to TraderTraitor (TRM Labs, high confidence). Binance's post-mortem as relayed by press: engineer endpoints compromised in June (infected installer) and September (fake job interview), an internal AI tool used to obtain a deployment token, then 50 pre-signed EIP-7702 authorizations. Analyses of the incident recommend shortening deploy-token lifetimes and treating the path from developer machines into signing infrastructure as privileged.
PRESTON_META

echo "P-385: Deploy Path Into the Signing Environment"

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

TARGET_RE='(signer|signing|custody|wallet|mpc|hsm|treasury|withdrawal)[A-Za-z0-9_.-]*'
DEPLOY_RE='kubectl[[:space:]]+(apply|set|rollout|create|exec|run)|helm[[:space:]]+(upgrade|install)|docker[[:space:]]+(push|run)|aws[[:space:]]+(ecs|lambda|eks)|gcloud[[:space:]]+(run|functions|container)|az[[:space:]]+(webapp|containerapp|aks)|terraform[[:space:]]+apply'
STATIC_RE='KUBECONFIG|KUBE_TOKEN|KUBE_CONFIG|DEPLOY_TOKEN|DOCKER_PASSWORD|REGISTRY_(PASSWORD|TOKEN)|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GCP_SA_KEY|GOOGLE_CREDENTIALS|AZURE_CREDENTIALS'
OIDC_RE='role-to-assume|workload_identity|google-github-actions/auth|azure/login|aws-actions/configure-aws-credentials'
GATE_RE='environment:|required[_ -]?reviewers|manual[_ -]?approval|approval[_ -]?required|when:[[:space:]]*manual|input[[:space:]]*message'

files="$(_pq_files -i "$DEPLOY_RE" --include='*.yml' --include='*.yaml' --include='Jenkinsfile' --include='*.sh' --include='Makefile' --include='*.tf' --include='.gitlab-ci.yml')"
total=0; stat=""; nogate=""
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  grep -qiE "$TARGET_RE" "$f" 2>/dev/null || continue
  total=$((total + 1))
  if grep -qE "$STATIC_RE" "$f" 2>/dev/null && ! grep -qE "$OIDC_RE" "$f" 2>/dev/null; then
    stat="${stat}$(grep -HnE "$STATIC_RE" "$f" 2>/dev/null | head -2)"$'\n'
  fi
  if ! grep -qiE "$GATE_RE" "$f" 2>/dev/null; then
    nogate="${nogate}$(grep -HniE "$DEPLOY_RE" "$f" 2>/dev/null | head -1)"$'\n'
  fi
done <<< "$files"
stat="$(printf '%s' "$stat" | grep -v '^$' || true)"
nogate="$(printf '%s' "$nogate" | grep -v '^$' || true)"
if [[ "$total" -eq 0 ]]; then
  record "SKIP" "P-385 Deploy path into signing" "No deploy automation targeting signing, custody or wallet workloads found"
else
  if [[ -n "$stat" ]]; then
    n=$(printf '%s\n' "$stat" | wc -l | tr -d ' ')
    record "WARN" "P-385 Static deploy credentials" "$n place(s) deploy to a signing or custody workload with a static credential and no OIDC federation: whoever holds the token can deploy code beside the signer" "$(printf '%s\n' "$stat" | _pq_show)"
  else
    record "PASS" "P-385 Static deploy credentials" "No static credential reaches a signing workload deploy"
  fi
  if [[ -n "$nogate" ]]; then
    n=$(printf '%s\n' "$nogate" | wc -l | tr -d ' ')
    record "WARN" "P-385 Deploy approval gate" "$n deploy(s) into a signing or custody workload with no environment protection, reviewer or manual approval" "$(printf '%s\n' "$nogate" | _pq_show)"
  else
    record "PASS" "P-385 Deploy approval gate" "Every deploy into a signing workload has an approval gate"
  fi
fi
