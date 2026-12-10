#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-563
name: Install-Time Code Execution Surface
description: Finds code that runs on the developer's or CI machine at install time. npm preinstall, install, postinstall and prepare scripts that fetch or execute remote code (inline, or in the local script they call); JavaScript projects with a lockfile and neither an ignore-scripts setting nor a release-age delay (min-release-age, minimumReleaseAge, npmMinimalAgeGate); Rust build.rs files that use the network or shell out to a downloader; and Python setup.py files that use the network or a subprocess.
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
frameworks: OWASP-CICD:2022:CICD-SEC-3, NIST-SSDF:1.1:PW.4.4, NIST-CSF:2.0:GV.SC, ISO-27001:2022:8.28, CIS-v8:16.5
cwe: 494
tags: incident-2026,supply-chain-ci
false_positive_rate: medium
performance_class: fast
origin: Reported in 2026 vendor and researcher write-ups: the Shai-Hulud and ChainDrop npm worm waves (August) ran from install-time scripts and then persisted in developer tooling, and the TrapDoor campaign (May) used postinstall, import-time and build.rs payloads aimed at crypto developers; not independently reproduced here.
PRESTON_META

echo "P-563: Install-Time Code Execution Surface"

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

# Install-time surface in the repository's own manifests. What a dependency's lifecycle scripts do
# at install time is a property of the resolved dependency tree, which only the lockfile and a
# runtime audit show; this check covers what the repository itself declares and configures.
# A comment line is never a hit: shell, JS, Rust and Python comment prefixes are filtered out.
_SC_NOCOMMENT='^[^:]+:[0-9]+:[[:space:]]*(//|#|\*|/\*)'
_SC_NOCOMMENT_GUARD='^[^:]+:[0-9]+:[[:space:]]*(//|#|;|\*|/\*)'
_SC_NET_INLINE='curl|wget|https?://|invoke-webrequest|powershell|(^|[^a-z0-9_])iwr[[:space:]]|npx[[:space:]]+(-y|--yes)|bunx|(pnpm|yarn)[[:space:]]+dlx|npm[[:space:]]+(i|install)[[:space:]]+(-g|--global)|[|][[:space:]]*(ba)?sh|base64[[:space:]]+(-d|--decode)|node[[:space:]]+-e|python[0-9.]*[[:space:]]+-c|eval[[:space:]]'
_SC_NET_SCRIPT='https?://|require[(][^)]*(http|https|net)[^)]*[)]|fetch[(]|curl[[:space:]]|wget[[:space:]]|urllib|requests[.](get|post)|invoke-webrequest|XMLHttpRequest|(http|https)[.](get|request)|Net::HTTP'

# --- 1. npm lifecycle scripts that fetch or execute remote code -------------------------------
_sc_pkgs="$(_pq_files '.' --include='package.json' | head -50)"
if [[ -z "$_sc_pkgs" ]]; then
  record "SKIP" "P-563 Lifecycle scripts fetching remote code" "No package.json found"
else
  _sc_lc="$(_pq_scan '"(preinstall|install|postinstall|prepare)"[[:space:]]*:[[:space:]]*"' --include='package.json' | grep -vE "$_SC_NOCOMMENT" || true)"
  _sc_hits=""
  while IFS= read -r _sc_l; do
    [[ -n "$_sc_l" ]] || continue
    _sc_f="${_sc_l%%:*}"; _sc_rest="${_sc_l#*:}"; _sc_ln="${_sc_rest%%:*}"; _sc_txt="${_sc_rest#*:}"
    if printf '%s\n' "$_sc_txt" | grep -qiE "$_SC_NET_INLINE"; then
      _sc_hits="$_sc_hits$_sc_f:$_sc_ln"$'\n'; continue
    fi
    _sc_dir="$(dirname "$_sc_f")"
    for _sc_tok in $(printf '%s\n' "$_sc_txt" | grep -oE '[A-Za-z0-9_./-]+\.(js|mjs|cjs|ts|sh|py)'); do
      _sc_tok="${_sc_tok#./}"
      case "$_sc_tok" in *..*) continue ;; esac
      [[ -f "$_sc_dir/$_sc_tok" ]] || continue
      if grep -vE '^[[:space:]]*(//|#|\*|/\*)' "$_sc_dir/$_sc_tok" 2>/dev/null | grep -qiE "$_SC_NET_SCRIPT"; then
        _sc_hits="$_sc_hits$_sc_f:$_sc_ln"$'\n'; break
      fi
    done
  done <<< "$_sc_lc"
  _sc_hits="$(printf '%s' "$_sc_hits" | grep . || true)"
  if [[ -n "$_sc_hits" ]]; then
    n=$(printf '%s\n' "$_sc_hits" | grep -c .)
    record "WARN" "P-563 Lifecycle scripts fetching remote code" "$n preinstall, install, postinstall or prepare script(s) fetch or execute remote code (directly or through the local script they call); this runs on every developer and CI install" "$(printf '%s\n' "$_sc_hits" | _pq_show)"
  else
    record "PASS" "P-563 Lifecycle scripts fetching remote code" "No lifecycle script fetches or executes remote code"
  fi
fi

# --- 2. Install-time hardening where a JavaScript lockfile exists -----------------------------
_sc_prune=(); for _sc_a in "${_PQ_XD[@]}"; do _sc_prune+=(-name "${_sc_a#--exclude-dir=}" -prune -o); done
_sc_locks="$(find "$SRC" -mindepth 1 "${_sc_prune[@]}" -type f \( -name package-lock.json -o -name yarn.lock -o -name pnpm-lock.yaml -o -name bun.lock -o -name bun.lockb \) -print 2>/dev/null \
  | PFX="$SRC/" awk '{ r = $0; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1); if (r !~ /(^|\/)(tests?|__tests__|specs?|e2e|mocks?|examples?)\//) print }' \
  | LC_ALL=C sort | head -10)"
if [[ -z "$_sc_locks" ]]; then
  record "SKIP" "P-563 Install-time hardening" "No JavaScript lockfile found"
else
  # A guard counts only when it protects: ignore-scripts set true (or passed as a flag that is not
  # followed by false or 0), yarn's enableScripts false, a non-zero release-age delay, or an
  # allowlist of packages permitted to run scripts. Commented lines do not count, and the
  # answer is a file:line location, never the text of the line.
  _SC_GUARD="ignore-scripts[\"']?[[:space:]]*[=:][[:space:]]*[\"']?(true|yes|1)([^[:alnum:]_]|\$)|--ignore-scripts([[:space:]\"']|\$)|enableScripts[\"']?[[:space:]]*:[[:space:]]*false|(min-release-age|minimumReleaseAge|npmMinimalAgeGate)[\"']?[[:space:]]*[=:][[:space:]]*[\"']?[1-9]|onlyBuiltDependencies|only-built-dependencies"
  _SC_GUARD_OFF="ignore-scripts[\"']?[[:space:]=:]+(false|no|0)([^[:alnum:]_]|\$)"
  _sc_guard="$(_pq_scan -i "$_SC_GUARD" \
    --include='.npmrc' --include='.yarnrc' --include='.yarnrc.yml' --include='pnpm-workspace.yaml' --include='bunfig.toml' --include='package.json' \
    --include='*.yml' --include='*.yaml' --include='Dockerfile' --include='Makefile' --include='*.sh' \
    | grep -vE "$_SC_NOCOMMENT_GUARD" | grep -viE "$_SC_GUARD_OFF" | head -1 | cut -d: -f1,2 || true)"
  if [[ -n "$_sc_guard" ]]; then
    record "PASS" "P-563 Install-time hardening" "An ignore-scripts setting or a release-age delay is configured (${_sc_guard#"$SRC"/})"
  else
    _sc_lockhits="$(printf '%s\n' "$_sc_locks" | awk '{ print $0 ":1" }')"
    record "WARN" "P-563 Install-time hardening" "A lockfile exists but no ignore-scripts setting and no release-age delay (min-release-age, minimumReleaseAge, npmMinimalAgeGate) is configured; a freshly published malicious version installs and runs its scripts immediately" "$(printf '%s\n' "$_sc_lockhits" | _pq_show)"
  fi
fi

# --- 3. Rust build.rs that uses the network ----------------------------------------------------
_sc_brs="$(_pq_files '.' --include='build.rs' | head -1)"
if [[ -z "$_sc_brs" ]]; then
  record "SKIP" "P-563 Rust build scripts" "No build.rs found"
else
  _sc_rs="$(_pq_scan 'reqwest|ureq|hyper::|curl::|attohttpc|isahc|TcpStream|UdpSocket|std::net|Command::new[(]"(sh|bash|powershell|pwsh|cmd|curl|wget)"' --include='build.rs' | grep -vE "$_SC_NOCOMMENT" || true)"
  if [[ -n "$_sc_rs" ]]; then
    n=$(printf '%s\n' "$_sc_rs" | grep -c .)
    record "WARN" "P-563 Rust build scripts" "$n build.rs line(s) use the network or shell out to a downloader; the script runs at compile time on every machine that builds the crate" "$(printf '%s\n' "$_sc_rs" | _pq_show)"
  else
    record "PASS" "P-563 Rust build scripts" "No build.rs uses the network or a downloader"
  fi
fi

# --- 4. Python setup.py that uses the network or a subprocess ---------------------------------
_sc_setup="$(_pq_files '.' --include='setup.py' | head -1)"
if [[ -z "$_sc_setup" ]]; then
  record "SKIP" "P-563 Python setup scripts" "No setup.py found"
else
  _sc_py="$(_pq_scan 'urllib|urlopen|requests[.]|http[.]client|socket[.]|subprocess|os[.]system|os[.]popen|b64decode|exec[(]|eval[(]' --include='setup.py' | grep -vE "$_SC_NOCOMMENT" || true)"
  if [[ -n "$_sc_py" ]]; then
    n=$(printf '%s\n' "$_sc_py" | grep -c .)
    record "WARN" "P-563 Python setup scripts" "$n setup.py line(s) use the network, a subprocess or dynamic execution; setup.py runs arbitrary code when the package is built or installed from source" "$(printf '%s\n' "$_sc_py" | _pq_show)"
  else
    record "PASS" "P-563 Python setup scripts" "No setup.py uses the network, a subprocess or dynamic execution"
  fi
fi
