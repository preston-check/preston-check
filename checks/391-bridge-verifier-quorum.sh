#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-391
name: Bridge Verifier Quorum
description: Finds cross-chain message verification configured to trust a single party. A LayerZero security config with one required DVN and no optional threshold, a bridge or messaging quorum (threshold, numConfirmations, setThreshold) of 1, and a verifier or attester that reads chain state through one RPC provider with no fallback or quorum provider. With one verifier, whoever deceives or compromises it, or the node it reads from, can attest to a message that never happened. Paths that name a testnet or local network are ignored.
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
frameworks: OWASP-SC-Top-10:2025:SC01, CCSS:9.0
cwe: 654
tags: incident-2026,defi-bridge
false_positive_rate: medium
performance_class: fast
origin: Reported KelpDAO rsETH loss of 2026-04-18 (about $292M): Chainalysis's account is that LayerZero's RPC nodes were poisoned and the only configured DVN attested to a burn that never happened, which Kelp disputes; this check flags the one-verifier precondition, not that incident's cause.
PRESTON_META

echo "P-391: Bridge Verifier Quorum"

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

# A failed awk pass must never read as "nothing found": helpers run inside $(...), so they record a failure in a scratch file.
_VQ_FAIL="$(mktemp "${TMPDIR:-/tmp}/preston-p391.XXXXXX" 2>/dev/null)" || _VQ_FAIL=""
_vq_mark() { [[ -n "$_VQ_FAIL" ]] && printf 'x\n' >> "$_VQ_FAIL"; return 0; }
_vq_failed() { [[ -z "$_VQ_FAIL" || -s "$_VQ_FAIL" ]]; }
[[ "$(printf 'a\n' | LC_ALL=C awk '{ print }' 2>/dev/null)" == "a" ]] || _vq_mark

# A one-validator testnet is how those networks are meant to run, so paths naming one are not findings.
VQ_TESTNET='(^|[^a-z0-9])(testnets?|devnets?|localnets?|localhost|sandbox|sepolia|goerli|holesky|amoy|fuji|regtest)([^a-z0-9]|$)'
BR_RE='layerzero|hyperlane|multisigism|wormhole|guardian|axelar|ccip|transceiver|cross.?chain|bridge|interchain|relayer|attest|messagebus'
VER_RE='(^|[^a-z0-9])dvn([^a-z0-9]|$)|attester|attestation|verifier|guardian'
# Quorum keys, and the value 1 (or a larger value) assigned to them; setThreshold(1) is the call form.
Q_KEY='((^|[^A-Za-z0-9_])(threshold|numConfirmations(Required)?|quorum|minSigners|requiredSignatures|signatureThreshold|validatorThreshold|attesterThreshold|verifierThreshold|transceiverThreshold|guardianQuorum|minValidators)|(^|[^A-Za-z0-9])(THRESHOLD|QUORUM))'
Q1_RE="${Q_KEY}"'[^A-Za-z0-9_=:(]*[:=][[:space:]]*1([^0-9A-Za-z_.]|$)|(^|[^A-Za-z0-9_])(setThreshold|setQuorum|setValidatorThreshold)[[:space:]]*\([[:space:]]*1[[:space:]]*[,)]'
QN_RE="${Q_KEY}"'[^A-Za-z0-9_=:(]*[:=][[:space:]]*([2-9]|[1-9][0-9]+)([^0-9A-Za-z_.]|$)'
PROV_RE='JsonRpcProvider[[:space:]]*\(|new[[:space:]]+(Web3|WebSocketProvider|HttpProvider)[[:space:]]*\(|Web3\.HTTPProvider|HTTPProvider[[:space:]]*\(|createPublicClient|ethclient\.Dial|rpc\.Dial|ethers\.getDefaultProvider'
RED_RE='FallbackProvider|fallback[[:space:]]*\(|fallbackTransport|quorum|redundan|multi.?(rpc|provider|client)|rpc_?urls|backup.?rpc|secondary.?rpc|fallback.?rpc|failover'
RPCKEY='(rpcUrls|rpc_urls|rpcEndpoints|rpcs|rpcURLs)'

# Keeps "path[:line:text]" lines whose path (relative to the scan root) does not name a testnet.
_vq_live() {
  SKIP="$VQ_TESTNET" PFX="$SRC/" LC_ALL=C awk '{ r = $0; p = ENVIRON["PFX"]; if (index(r, p) == 1) r = substr(r, length(p) + 1); split(r, a, ":"); if (tolower(a[1]) !~ ENVIRON["SKIP"]) print }' || _vq_mark
}

# Reads file names on stdin and prints grep -Hn style lines for the regex given as the argument.
_vq_grep() {
  tr '\n' '\0' | xargs -0 grep -HnIE -e "$1" 2>/dev/null
}

# Keeps grep -Hn style lines whose file also matches every regex given as an argument (case-insensitive).
_vq_gate() {
  local all f re ok
  all="$(cat)"
  [[ -n "$all" ]] || return 0
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    ok=1
    for re in "$@"; do
      grep -qiE "$re" "$f" 2>/dev/null || ok=0
    done
    if [[ "$ok" -eq 1 ]]; then
      printf '%s\n' "$all" | F="$f" LC_ALL=C awk -F: '$1 == ENVIRON["F"]' || _vq_mark
    fi
  done <<< "$(printf '%s\n' "$all" | cut -d: -f1 | LC_ALL=C awk '!seen[$0]++' || _vq_mark)"
  return 0
}

# Reads file names on stdin; prints file:line: for every `key = [ ... ]`, `key: [ ... ]` or
# `key = new T[](1)` holding exactly one element (multi-line lists are joined up to the closing
# bracket), and for every line matching the "direct" regex, unless a line matching the "mitigation"
# regex sits within 12 lines of it. Both regexes may be empty.
_vq_arrays() {
  { tr '\n' '\0' | xargs -0 env LC_ALL=C awk -v key="$1" -v cnt="$2" -v mit="$3" '
    function single(body,   t) {
      t = body; gsub(/[ \t\r]+/, "", t); sub(/,$/, "", t)
      return (t != "" && index(t, ",") == 0)
    }
    function finish(   i, j, d, ok) {
      for (i = 1; i <= ns; i++) {
        ok = 0
        for (j = 1; j <= np; j++) { d = pos[j] - site[i]; if (d < 0) d = -d; if (d <= 12) ok = 1 }
        if (!ok) print cur ":" site[i] ":"
      }
      ns = 0; np = 0
    }
    BEGIN {
      re1 = key "[^A-Za-z0-9_=:]*[:=][ \t]*\\["
      re2 = key "[ \t]*=[ \t]*new[ \t]+[A-Za-z0-9_]+[ \t]*\\[[ \t]*\\][ \t]*\\([ \t]*1[ \t]*\\)"
    }
    FNR == 1 { finish(); cur = FILENAME; collecting = 0 }
    {
      if (mit != "" && $0 ~ mit) pos[++np] = FNR
      if (cnt != "" && $0 ~ cnt) site[++ns] = FNR
      if (collecting) {
        buf = buf " " $0; seen++
        if (index(buf, "]") > 0) { if (single(substr(buf, 1, index(buf, "]") - 1))) site[++ns] = start; collecting = 0 }
        else if (seen > 40) collecting = 0
      } else if (match($0, re1)) {
        rest = substr($0, RSTART + RLENGTH)
        if (index(rest, "]") > 0) { if (single(substr(rest, 1, index(rest, "]") - 1))) site[++ns] = FNR }
        else { collecting = 1; buf = rest; start = FNR; seen = 0 }
      } else if ($0 ~ re2) site[++ns] = FNR
    }
    END { finish() }
  '; } || _vq_mark
}

vq_done=0

# A. LayerZero: a security config that names one required DVN and no optional threshold.
lz_set="$(_pq_files 'requiredDVNCount[^A-Za-z0-9_=:]*[:=][[:space:]]*[0-9]|requiredDVNs[^A-Za-z0-9_=:]*[:=][[:space:]]*(\[|new)' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | _vq_live)"
if [[ -n "$lz_set" ]]; then
  vq_done=1
  lz_hits="$(printf '%s\n' "$lz_set" | _vq_arrays 'requiredDVNs' 'requiredDVNCount[^A-Za-z0-9_=:]*[:=][ \t]*1([^0-9A-Za-z_.]|$)' 'optionalDVNThreshold[^A-Za-z0-9_=:]*[:=][ \t]*[1-9]')"
  if [[ -n "$lz_hits" ]]; then
    n=$(printf '%s\n' "$lz_hits" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
    record "WARN" "P-391 LayerZero DVN quorum" "$n file(s) configure one required DVN with no optional DVN threshold: a single deceived or compromised verifier can attest to any message" "$(printf '%s\n' "$lz_hits" | _pq_show)"
  else
    n=$(printf '%s\n' "$lz_set" | wc -l | tr -d ' ')
    record "PASS" "P-391 LayerZero DVN quorum" "$n file(s) set a DVN quorum and none relies on a single required DVN without an optional threshold"
  fi
fi

# B. Bridge or messaging quorum of 1 in a file that is about cross-chain verification.
# The quorum regexes are costly on BSD grep, so a cheap word filter picks the candidate files first.
q_cand="$(_pq_files -i 'threshold|quorum|numConfirmations|minSigners|requiredSignatures|minValidators' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | _vq_live)"
q1=""
qn=""
if [[ -n "$q_cand" ]]; then
  q1="$(printf '%s\n' "$q_cand" | _vq_grep "$Q1_RE" | _vq_gate "$BR_RE")"
  qn="$(printf '%s\n' "$q_cand" | _vq_grep "$QN_RE" | _vq_gate "$BR_RE")"
fi
if [[ -n "$q1" ]]; then
  vq_done=1
  n=$(printf '%s\n' "$q1" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
  record "WARN" "P-391 Bridge verifier threshold" "$n cross-chain file(s) set a signer, validator or confirmation quorum of 1: one key or node decides every message" "$(printf '%s\n' "$q1" | _pq_show)"
elif [[ -n "$qn" ]]; then
  vq_done=1
  n=$(printf '%s\n' "$qn" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
  record "PASS" "P-391 Bridge verifier threshold" "$n cross-chain file(s) set a verifier quorum above 1"
fi

# C. A verifier or attester that reads chain state through one RPC provider.
rp_bad=""
rp_ok=0
rp_files="$(_pq_files "$PROV_RE" "${_PQ_CODE[@]}" | _vq_live)"
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  if ! grep -qiE "$VER_RE" "$f" 2>/dev/null || ! grep -qiE "$BR_RE" "$f" 2>/dev/null; then continue; fi
  if grep -qiE "$RED_RE" "$f" 2>/dev/null; then
    rp_ok=$((rp_ok + 1))
  else
    rp_bad="${rp_bad}$(grep -HnIE -e "$PROV_RE" "$f" 2>/dev/null)"$'\n'
  fi
done <<< "$rp_files"
rpa_files="$(_pq_files "${RPCKEY}"'[^A-Za-z0-9_=:]*[:=][[:space:]]*(\[|new)' "${_PQ_CODE[@]}" "${_PQ_CONF[@]}" | _vq_live)"
if [[ -n "$rpa_files" ]]; then
  rpa_hits="$(printf '%s\n' "$rpa_files" | _vq_arrays "$RPCKEY" '' '' | _vq_gate "$VER_RE" "$BR_RE")"
  rp_bad="${rp_bad}${rpa_hits}"$'\n'
fi
rp_bad="$(printf '%s\n' "$rp_bad" | grep -v '^$' || true)"
if [[ -n "$rp_bad" ]]; then
  vq_done=1
  n=$(printf '%s\n' "$rp_bad" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
  record "WARN" "P-391 Verifier RPC redundancy" "$n verifier file(s) read chain state through a single RPC endpoint with no fallback or quorum provider: a poisoned node feeds the verifier false state" "$(printf '%s\n' "$rp_bad" | _pq_show)"
elif [[ "$rp_ok" -gt 0 ]]; then
  vq_done=1
  record "PASS" "P-391 Verifier RPC redundancy" "$rp_ok verifier file(s) construct chain providers and show a fallback or quorum provider"
fi

if _vq_failed; then
  record "WARN" "P-391 Bridge verifier quorum" "A file could not be parsed (awk failed); findings above may be incomplete"
elif [[ "$vq_done" -eq 0 ]]; then
  record "SKIP" "P-391 Bridge verifier quorum" "No cross-chain verifier configuration found"
fi
[[ -z "$_VQ_FAIL" ]] || rm -f "$_VQ_FAIL"
