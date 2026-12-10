#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-562
name: Publish Pipeline Trust and Registry Credentials
description: Finds GitHub Actions release plumbing that lets an outsider or a stray push reach a registry. An id-token write permission in a workflow that also runs on an untrusted trigger, or that restores a cache an untrusted-trigger workflow can write; publish steps (npm, twine, cargo, vsce, ovsx, store uploads) and provenance attestations (--provenance, attest-build-provenance, slsa-github-generator) that run on a branch push with no environment gate, since valid provenance proves where an artifact was built and not that the change was authorised; and long-lived registry or store tokens (NPM_TOKEN, PYPI_API_TOKEN, CARGO_REGISTRY_TOKEN, VSCE_PAT, OVSX_PAT, CHROME_ keys) referenced from workflows.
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
frameworks: OWASP-CICD:2022:CICD-SEC-2, OWASP-CICD:2022:CICD-SEC-6, OWASP-CICD:2022:CICD-SEC-1, NIST-SSDF:1.1:PS.1.1, SLSA:1.0:Build-L2, ISO-27001:2022:8.4
cwe: 284
tags: incident-2026,supply-chain-ci
false_positive_rate: medium
performance_class: fast
origin: Reported in vendor post-mortems: TanStack (May 2026, cache poisoning from an untrusted workflow to the release job's OIDC token, publishing with valid provenance), the Injective SDK (July 2026, a push-to-publish workflow whose compromise stole wallet keys), axios (March 2026, a CLI publish step sitting beside trusted publishing), AsyncAPI (July 2026, malicious versions published with valid provenance) and the Trust Wallet browser extension (December 2025, a store API key in leaked CI secrets).
PRESTON_META

echo "P-562: Publish Pipeline Trust and Registry Credentials"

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

# GitHub Actions only. Static reading of triggers, permissions and steps: whether an environment
# actually has required reviewers, or whether a cache key is really shared, is repository
# settings and runtime state that a source tree does not show.
# Enumerated straight from the repository root's .github with no name-based skip or prune: a
# composite action kept under .github/actions/test/ is still a workflow input, and a scan root
# named vendor, build or dist must not be pruned away.
_SC_WF="$(find "$SRC/.github/workflows" "$SRC/.github/actions" -type f \( -name '*.yml' -o -name '*.yaml' \) -print 2>/dev/null | LC_ALL=C sort)"

IFS= read -r -d '' _SC_AWK <<'AWK' || true
function ind(s,  t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
function reset_file() {
  curfile = FILENAME; section = ""; injobs = 0; onind = -1; cur_trig = ""
  tpr = 0; tprt = 0; tic = 0; tiss = 0; twr = 0; tpush = 0; ptags = 0; pbranch = 0
  wf_idt = 0; cache = 0; jind = -1; nj = 0; cur = 0; jcind = -1; prev_defaults = -1; in_body = 0; body_ind = 0
}
function note_trigger(nm) {
  if (nm == "pull_request") tpr = 1
  else if (nm == "pull_request_target") tprt = 1
  else if (nm == "issue_comment") tic = 1
  else if (nm == "issues") tiss = 1
  else if (nm == "workflow_run") twr = 1
  else if (nm == "push") tpush = 1
  cur_trig = nm
}
function fileflush(  i, trig_u, trig_d, brpush, idtline) {
  trig_u = tpr || tprt || tic || tiss || twr
  trig_d = tprt || twr || tic || tiss
  brpush = tpush && !(ptags && !pbranch)
  idtline = wf_idt
  if (wf_idt) print curfile ":" wf_idt ":IDT"
  for (i = 1; i <= nj; i++) {
    if (jidt[i]) { if (!idtline) idtline = jidt[i]; print curfile ":" jidt[i] ":IDT" }
    if (jpub[i]) {
      print curfile ":" jpub[i] ":PUB"
      if (brpush && !jenv[i]) print curfile ":" jpub[i] ":PUSHPUB"
    }
  }
  if (idtline) {
    if (trig_u) print curfile ":" idtline ":IDT_U"
    if (cache) print curfile ":" idtline ":CACHE_IDT"
  }
  if (trig_d && cache) print curfile ":" cache ":CACHE_D"
}
BEGIN {
  PUB = "(^|[^a-z0-9_-])(npm|pnpm|bun)[ ]+(run[ ]+)?publish([^a-z0-9_]|$)|yarn[ ]+(npm[ ]+)?publish|twine[ ]+upload|cargo[ ]+publish|(^|[^a-z0-9_-])(vsce|ovsx)[ ]+publish|gem[ ]+push|dotnet[ ]+nuget[ ]+push|uses[\"']?:[ ]*[\"']?[^ ]*(gh-action-pypi-publish|chrome-webstore|chrome-extension-upload|publish-vscode-extension|js-devtools/npm-publish|plasmohq/bpp|open-vsx|actions/attest|slsa-framework/slsa-github-generator)|--provenance([ ]|$|=true|=mode)"
  TOK = "secrets[.](npm_token|npm_auth_token|node_auth_token|npm_[a-z_]*token|pypi_[a-z_]*|twine_[a-z_]*|cargo_registry_[a-z_]*|cargo_[a-z_]*token|crates_[a-z_]*|rubygems_[a-z_]*|nuget_[a-z_]*|vsce_[a-z_]*|ovsx_[a-z_]*|open_vsx_[a-z_]*|openvsx_[a-z_]*|chrome_[a-z_]*|cws_[a-z_]*|webstore_[a-z_]*)"
  CACHE = "^[ ]*(-[ ]+)?uses:[ ]*[^ ]*(actions/cache|rust-cache)|^[ ]+(bundler-)?cache:[ ]*[\"']?(npm|yarn|pnpm|pip|pipenv|poetry|gradle|maven|sbt|true)"
}
FNR == 1 { if (seen) fileflush(); reset_file(); seen = 1 }
{ sub(/\r$/, ""); cmt = 0 }
/^[ ]*#/ { if (in_body && ind($0) > body_ind) cmt = 1; else { in_body = 0; next } }
/^[ ]*$/ { next }
{
  l = tolower($0); n = ind($0)
  jobhdr = 0; defrun = (prev_defaults >= 0 && n > prev_defaults && $0 !~ /^[ ]*-[ ]/)
  if (in_body && n <= body_ind) in_body = 0
  if ($0 ~ /^[A-Za-z"']/) {
    key = l; sub(/:.*/, "", key); gsub(/["' ]/, "", key)
    section = key; injobs = (key == "jobs"); cur = 0; cur_trig = ""
    if (key == "on") {
      onind = -1; v = l; sub(/^["']?on["']?:[ ]*/, "", v); sub(/#.*$/, "", v)
      gsub(/[^a-z0-9_]+/, " ", v); m = split(v, parts, " ")
      for (q = 1; q <= m; q++) note_trigger(parts[q])
      cur_trig = ""
    }
  } else if (section == "on") {
    if (onind < 0) onind = n
    if (n == onind) { k = l; sub(/^[ ]+(-[ ]+)?/, "", k); sub(/[^a-z0-9_].*$/, "", k); note_trigger(k) }
    if (cur_trig == "push") { if (l ~ /tags:/) ptags = 1; if (l ~ /branches/) pbranch = 1 }
  }
  if (section == "permissions" && (l ~ /id-token:[ ]*write/ || l ~ /write-all/)) wf_idt = FNR
  if (l ~ TOK) print curfile ":" FNR ":TOKEN"
  if (!cache && l ~ CACHE) cache = FNR
  is_exec = (in_body && !cmt) || l ~ /^[ ]*(-[ ]+)?["']?(run|uses)["']?:/
  if (injobs) {
    if (jind < 0 && n > 0) jind = n
    if (n > 0 && n == jind && $0 ~ /^[ ]+[A-Za-z0-9_"'-]+:/) {
      jobhdr = 1; nj++; cur = nj; jidt[nj] = 0; jpub[nj] = 0; jenv[nj] = 0; jcind = -1
    } else if (cur > 0) {
      if (jcind < 0) jcind = n
      if (!in_body && (l ~ /id-token:[ ]*write/ || l ~ /^[ ]+permissions:[ ]*write-all/)) jidt[cur] = FNR
      if (n == jcind && l ~ /^[ ]+environment:/) jenv[cur] = 1
      if (is_exec && !jpub[cur] && l ~ PUB) jpub[cur] = FNR
    }
  }
  if (!in_body && !jobhdr && !defrun && $0 ~ /^[ ]*(-[ ]+)?["']?(run|script)["']?:/) {
    kc = n; t = $0
    if (t ~ /^[ ]*-[ ]+/) { sub(/^[ ]*-[ ]+/, "", t); kc = length($0) - length(t) }
    in_body = 1; body_ind = kc
  }
  prev_defaults = (!in_body && l ~ /^[ ]*["']?defaults["']?:[ ]*(#.*)?$/ && (n == 0 || n == jcind)) ? n : -1
}
END { if (seen) fileflush() }
AWK

# A failed parse must never read as a clean result: keep the exit status and report it.
_sc_rc=0; _sc_out=""
_sc_wfloc="$(printf '%s\n' "$_SC_WF" | sed 's/$/:1/')"
if [[ -n "$_SC_WF" ]]; then
  _sc_raw="$(printf '%s\n' "$_SC_WF" | tr '\n' '\0' | LC_ALL=C xargs -0 awk "$_SC_AWK" 2>/dev/null)" || _sc_rc=$?
  _sc_out="$(printf '%s\n' "$_sc_raw" | LC_ALL=C sort -u)"
fi

if [[ -z "$_SC_WF" ]]; then
  record "SKIP" "P-562 OIDC token reachable from untrusted code" "No GitHub Actions workflows found"
  record "SKIP" "P-562 Publish on branch push" "No GitHub Actions workflows found"
  record "SKIP" "P-562 Long-lived registry tokens" "No GitHub Actions workflows found"
elif [[ "$_sc_rc" -ne 0 ]]; then
  record "WARN" "P-562 OIDC token reachable from untrusted code" "could not parse the GitHub Actions workflows (awk exited $_sc_rc); result unknown, nothing was checked" "$(printf '%s\n' "$_sc_wfloc" | _pq_show)"
  record "WARN" "P-562 Publish on branch push" "could not parse the GitHub Actions workflows (awk exited $_sc_rc); result unknown, nothing was checked" "$(printf '%s\n' "$_sc_wfloc" | _pq_show)"
  record "WARN" "P-562 Long-lived registry tokens" "could not parse the GitHub Actions workflows (awk exited $_sc_rc); result unknown, nothing was checked" "$(printf '%s\n' "$_sc_wfloc" | _pq_show)"
else
  _sc_idt="$(printf '%s\n' "$_sc_out" | grep -c ':IDT$')"
  _sc_idtu="$(printf '%s\n' "$_sc_out" | grep ':IDT_U$' || true)"
  _sc_wcache="$(printf '%s\n' "$_sc_out" | grep -c ':CACHE_D$')"
  _sc_ccache=""
  if [[ "$_sc_wcache" -gt 0 ]]; then _sc_ccache="$(printf '%s\n' "$_sc_out" | grep ':CACHE_IDT$' || true)"; fi
  _sc_oidc="$(printf '%s\n%s\n' "$_sc_idtu" "$_sc_ccache" | grep . | LC_ALL=C sort -u || true)"
  _sc_npub="$(printf '%s\n' "$_sc_out" | grep -c ':PUB$')"
  _sc_push="$(printf '%s\n' "$_sc_out" | grep ':PUSHPUB$' || true)"
  _sc_tok="$(printf '%s\n' "$_sc_out" | grep ':TOKEN$' || true)"

  if [[ "$_sc_idt" -eq 0 ]]; then
    record "SKIP" "P-562 OIDC token reachable from untrusted code" "No id-token: write permission in any workflow"
  elif [[ -n "$_sc_oidc" ]]; then
    n=$(printf '%s\n' "$_sc_oidc" | grep -c .)
    record "WARN" "P-562 OIDC token reachable from untrusted code" "$n workflow(s) grant id-token: write and also run on an untrusted trigger (pull_request, pull_request_target, issue_comment, issues, workflow_run) or restore a cache that such a workflow can write; poisoned cache or PR code can mint the OIDC identity and publish with valid provenance" "$(printf '%s\n' "$_sc_oidc" | _pq_show)"
  else
    record "PASS" "P-562 OIDC token reachable from untrusted code" "id-token: write is confined to workflows with no untrusted trigger and no shared cache"
  fi

  if [[ "$_sc_npub" -eq 0 ]]; then
    record "SKIP" "P-562 Publish on branch push" "No registry, store or provenance-attestation step found in workflows"
  elif [[ -n "$_sc_push" ]]; then
    n=$(printf '%s\n' "$_sc_push" | grep -c .)
    record "WARN" "P-562 Publish on branch push" "$n job(s) publish to a registry or store, or attest provenance, on a branch push with no environment: gate; any pushed commit ships and gets valid provenance (provenance proves where it was built, not that the change was authorised)" "$(printf '%s\n' "$_sc_push" | _pq_show)"
  else
    record "PASS" "P-562 Publish on branch push" "$_sc_npub publish or attest job(s), none running on a bare branch push without an environment gate"
  fi

  if [[ -n "$_sc_tok" ]]; then
    n=$(printf '%s\n' "$_sc_tok" | grep -c .)
    record "WARN" "P-562 Long-lived registry tokens" "$n workflow line(s) reference a long-lived registry or store token (npm, PyPI, crates.io, VS Code or Open VSX, Chrome Web Store); prefer trusted publishing and remove the token once it is configured" "$(printf '%s\n' "$_sc_tok" | _pq_show)"
  else
    record "PASS" "P-562 Long-lived registry tokens" "No long-lived registry or store token referenced from workflows"
  fi
fi
