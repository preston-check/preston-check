#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-565
name: Unverified Installer and Developer Bootstrap
description: Finds bootstrap commands that run code nobody verified, in README and docs, Dockerfiles, Makefiles, shell scripts and CI definitions. Download-and-pipe-to-shell (curl or wget into sh or bash, bash with process substitution, PowerShell iwr into iex), third-party Homebrew taps (a tap tracks a moving branch and has no pinned revision), npx with -y and global npm installs with no version, go install at latest, pip installs from a URL or git without a hash or commit pin, and installer downloads with no checksum or signature step (sha256sum -c, shasum -a 256 -c, cosign verify, gpg --verify, minisign -V) anywhere in the same file.
category: code-scan
severity: medium
languages: any
min_tier: free
runtime_class: static-grep
evidence_required: false
version: 1.0.0
added_in: 1.9.0
author_name: Preston-Check Maintainers
author_github: prestoncheck
frameworks: OWASP-CICD:2022:CICD-SEC-3, NIST-SSDF:1.1:PW.4.4, NIST-CSF:2.0:GV.SC, ISO-27001:2022:8.19, CIS-v8:2.5, PCI-DSS:4.0:6.3.2
cwe: 494
tags: incident-2026,supply-chain-ci
false_positive_rate: high
performance_class: fast
origin: Reported by Binance and relayed by The Hacker News (29 October 2026): the breach began with a trojanized Homebrew and pyenv install on a wallet DevOps engineer's laptop; the account is a reported post-mortem and was not independently verified here.
PRESTON_META

echo "P-565: Unverified Installer and Developer Bootstrap"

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

# Prose and code are indistinguishable to grep: a README sentence warning against "curl | sh"
# matches the same way an instruction to run it does. That is why this check is WARN-only and
# rated a high false-positive risk. Paths under tests/, examples/ and similar are excluded by the
# shared skip filter, so fixtures that quote these commands on purpose do not count. A line that
# starts with # is treated as a comment and skipped.
_SC_CURLSH='(curl|wget)[^|]*[|][[:space:]]*(sudo[[:space:]]+(-[A-Za-z]+[[:space:]]+)*)?(ba|z|da)?sh([^A-Za-z0-9_]|$)|(ba|z|da)?sh[[:space:]]+(-c[[:space:]]+)?[^[:alnum:][:space:]]?[$(<]+[[:space:]]*(curl|wget)|(source|eval|[.])[[:space:]]+[^[:alnum:][:space:]]?[$(<]+[[:space:]]*(curl|wget)|([Ii][Ww][Rr]|[Ii][Rr][Mm]|[Ii]nvoke-([Ww]eb[Rr]equest|[Rr]est[Mm]ethod))[^|]*[|][[:space:]]*([Ii][Ee][Xx]|[Ii]nvoke-[Ee]xpression)'
_SC_BREW='brew[[:space:]]+tap[[:space:]]+(-[-A-Za-z]+[[:space:]]+)*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|brew[[:space:]]+(install|reinstall|upgrade)[[:space:]]+(-[-A-Za-z]+[[:space:]]+)*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.@+-]+'
_SC_BREW_OFFICIAL='brew[[:space:]]+(tap|install|reinstall|upgrade)[[:space:]]+(-[-A-Za-z]+[[:space:]]+)*homebrew/'
_SC_NPX='npx[[:space:]]+(-y|--yes)[[:space:]]+(@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+([^A-Za-z0-9_.@/-]|$)|npx[[:space:]]+(-y|--yes)[[:space:]]+[^[:space:]]+@(latest|next|canary)'
_SC_NPMG='(npm|pnpm|bun|yarn)[[:space:]]+(global[[:space:]]+)?(i|install|add)[[:space:]]+(-[-A-Za-z]+[[:space:]]+)*(-g|--global)[[:space:]]+(-[-A-Za-z]+[[:space:]]+)*(@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+([^A-Za-z0-9_.@/-]|$)|(-g|--global)[[:space:]]+[^[:space:]]+@(latest|next|canary)|yarn[[:space:]]+global[[:space:]]+add[[:space:]]+(@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+([^A-Za-z0-9_.@/-]|$)'
_SC_GO='go[[:space:]]+install[[:space:]]+[^[:space:]]+@latest'
_SC_PIP='pip[0-9.]*[[:space:]]+install[[:space:]][^#]*(git[+][a-z]+://|https?://[^[:space:]]*(\.whl|\.tar\.gz|\.tgz|\.zip|\.git)([[:space:]#@]|$)|[[:space:]]@[[:space:]]*https?://)'
_SC_PIP_PINNED='--hash|@[0-9a-f]{40}([^0-9a-f]|$)'
_SC_DL='(curl|wget)[[:space:]][^|]*https?://[^[:space:]]*\.(sh|ps1|pkg|deb|rpm|msi|exe|dmg|AppImage|tar\.gz|tgz|zip)([^A-Za-z0-9]|$)'
_SC_VERIFY='sha(256|512)sum[[:space:]]+(-c|--check)|shasum[[:space:]]+(-a[[:space:]]*(256|512)[[:space:]]+)?(-c|--check)|cosign[[:space:]]+verify|gpg2?[[:space:]]+([^|]*[[:space:]])?--verify|gpgv[[:space:]]|minisign[[:space:]]+-V|slsa-verifier|gh[[:space:]]+attestation[[:space:]]+verify|signify[[:space:]]+-V'
_SC_COMMENT='^[^:]+:[0-9]+:[[:space:]]*#'
_SC_ALL="$_SC_CURLSH|$_SC_BREW|$_SC_NPX|$_SC_NPMG|$_SC_GO|$_SC_PIP|$_SC_DL"
_SC_FILES=(--include='*.md' --include='*.markdown' --include='*.rst' --include='*.txt' --include='*.adoc' --include='Dockerfile' --include='Dockerfile.*' --include='*.dockerfile' \
  --include='Makefile' --include='*.mk' --include='justfile' --include='Brewfile' --include='*.sh' --include='*.bash' --include='*.yml' --include='*.yaml')

_sc_all="$(_pq_scan "$_SC_ALL" "${_SC_FILES[@]}" | grep -vE "$_SC_COMMENT" || true)"
_sc_pipe="$(printf '%s\n' "$_sc_all" | grep -E "$_SC_CURLSH" || true)"
_sc_unp="$(printf '%s\n%s\n%s\n%s\n' \
  "$(printf '%s\n' "$_sc_all" | grep -E "$_SC_BREW" | grep -vE "$_SC_BREW_OFFICIAL" || true)" \
  "$(printf '%s\n' "$_sc_all" | grep -E "$_SC_NPX|$_SC_NPMG|$_SC_GO" || true)" \
  "$(printf '%s\n' "$_sc_all" | grep -E "$_SC_PIP" | grep -vE -e "$_SC_PIP_PINNED" || true)" \
  "" | grep . | LC_ALL=C sort -u || true)"
_sc_dl="$(printf '%s\n' "$_sc_all" | grep -E "$_SC_DL" | grep -vE "$_SC_CURLSH" || true)"

# Installer downloads whose file carries no checksum or signature step anywhere.
_sc_unver=""
if [[ -n "$_sc_dl" ]]; then
  while IFS= read -r _sc_f; do
    [[ -n "$_sc_f" ]] || continue
    grep -qE "$_SC_VERIFY" "$_sc_f" 2>/dev/null && continue
    _sc_unver="$_sc_unver$(printf '%s\n' "$_sc_dl" | grep -F -e "$_sc_f:" | head -1)"$'\n'
  done <<< "$(printf '%s\n' "$_sc_dl" | cut -d: -f1 | LC_ALL=C sort -u)"
  _sc_unver="$(printf '%s' "$_sc_unver" | grep . || true)"
fi

_sc_none=0
if [[ -z "$_sc_all" ]]; then
  _sc_surface="$(_pq_files '(curl|wget|brew|npx|npm[[:space:]]+(i|install)|go[[:space:]]+install|pip[0-9.]*[[:space:]]+install)[[:space:]]' "${_SC_FILES[@]}" | head -1)"
  [[ -n "$_sc_surface" ]] || _sc_none=1
fi

if [[ "$_sc_none" -eq 1 ]]; then
  record "SKIP" "P-565 Pipe-to-shell installers" "No bootstrap or install command found"
  record "SKIP" "P-565 Unpinned bootstrap commands" "No bootstrap or install command found"
  record "SKIP" "P-565 Installers without checksum or signature" "No installer download found"
else
  if [[ -n "$_sc_pipe" ]]; then
    n=$(printf '%s\n' "$_sc_pipe" | grep -c .)
    record "WARN" "P-565 Pipe-to-shell installers" "$n line(s) download and run code in one step (curl or wget into a shell, bash with process substitution, PowerShell iwr into iex); the code is never inspected or checksummed" "$(printf '%s\n' "$_sc_pipe" | _pq_show)"
  else
    record "PASS" "P-565 Pipe-to-shell installers" "No download is piped straight into a shell"
  fi

  if [[ -n "$_sc_unp" ]]; then
    n=$(printf '%s\n' "$_sc_unp" | grep -c .)
    record "WARN" "P-565 Unpinned bootstrap commands" "$n line(s) install from a moving target: a third-party Homebrew tap, npx with -y or a global npm install with no version, go install at latest, or pip from a URL or git with no hash or commit pin" "$(printf '%s\n' "$_sc_unp" | _pq_show)"
  else
    record "PASS" "P-565 Unpinned bootstrap commands" "No unpinned third-party tap, npx with -y, global npm install, go install at latest or URL pip install"
  fi

  if [[ -z "$_sc_dl" ]]; then
    record "SKIP" "P-565 Installers without checksum or signature" "No installer or binary download found"
  elif [[ -n "$_sc_unver" ]]; then
    n=$(printf '%s\n' "$_sc_unver" | grep -c .)
    record "WARN" "P-565 Installers without checksum or signature" "$n file(s) download an installer or binary with no checksum or signature step (sha256sum -c, shasum -a 256 -c, cosign verify, gpg --verify, minisign -V) anywhere in the same file" "$(printf '%s\n' "$_sc_unver" | _pq_show)"
  else
    record "PASS" "P-565 Installers without checksum or signature" "Every file that downloads an installer or binary also carries a checksum or signature step"
  fi
fi
