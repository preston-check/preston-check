#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-394
name: Lending Fork Valuation
description: Finds the valuation shapes that drained Compound and Aave style forks and vaults. An exchange rate or share price derived from balanceOf(address(this)) with no internal accounting (a direct token transfer moves it), a share-minting path with an empty-supply branch and no seeded, dead or virtual shares (first-depositor and empty-market manipulation), a spot price read from a Uniswap V3 slot0 or a Curve quote with no TWAP, a permissionless total-assets or AUM update in a contract that reads spot values, and a collateral factor above zero in configuration next to a deprecated market or a zero supply cap. Uniswap V2 getReserves spot reads are covered by P-306 and are not re-flagged here.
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
frameworks: OWASP-SC-Top-10:2025:SC02, OWASP-SC-Top-10:2025:SC07
cwe: 807
tags: incident-2026,defi-bridge
false_positive_rate: medium
performance_class: fast
origin: Reported incidents, with dates and amounts as reported and no post-mortem relied on here: Tectonic on Cronos (2026-08-30, about $120M; direct token transfers inflated the exchange rate and a thin DEX price was pumped), Kava Lend (2026-11-14, about $3.8M; a dormant market's supply index was inflated) and Makina (2026-01; a permissionless updateTotalAum read Curve spot).
PRESTON_META

echo "P-394: Lending Fork Valuation"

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
_LV_FAIL="$(mktemp "${TMPDIR:-/tmp}/preston-p394.XXXXXX" 2>/dev/null)" || _LV_FAIL=""
_lv_mark() { [[ -n "$_LV_FAIL" ]] && printf 'x\n' >> "$_LV_FAIL"; return 0; }
_lv_failed() { [[ -z "$_LV_FAIL" || -s "$_LV_FAIL" ]]; }
[[ "$(printf 'a\n' | LC_ALL=C awk '{ print }' 2>/dev/null)" == "a" ]] || _lv_mark

LV_SOL=(--include='*.sol')
BAL_THIS='balanceOf[[:space:]]*\([[:space:]]*address[[:space:]]*\([[:space:]]*this[[:space:]]*\)[[:space:]]*\)'
RATE_RE='exchangeRate|exchange_rate|pricePerShare|sharePrice|convertToShares|convertToAssets|previewDeposit|previewMint|previewRedeem|previewWithdraw|getCash|initialExchangeRate|totalAssets[[:space:]]*\('
EMPTY_RE='(totalSupply|_totalSupply|totalShares|_totalShares)[[:space:]]*(\([[:space:]]*\))?[[:space:]]*==[[:space:]]*0|(^|[^A-Za-z0-9_])supply[[:space:]]*==[[:space:]]*0'
# The rate does not depend on the raw token balance: assets are counted in storage, or a virtual offset makes a donation uneconomic.
ACCT_RE='total(Assets|Deposits?|Underlying|Cash|Managed|Staked|Held|Liquidity)[A-Za-z_]*[[:space:]]*[+-]=|_totalAssets[[:space:]]*[+-]=|(internal|tracked|accounted|stored|recorded)[A-Za-z_]*[Bb]alance[A-Za-z_]*[[:space:]]*[+-]=|_decimalsOffset|virtual(Shares|Assets|Balance)|VIRTUAL_(SHARES|ASSETS|BALANCE)'
# The first shares cannot be minted at a manipulable price: a locked minimum, dead shares, a seed deposit or a virtual offset.
SEED_RE='MINIMUM_LIQUIDITY|MIN_LIQUIDITY|minimumLiquidity|_mint[[:space:]]*\([[:space:]]*(address\(0\)|address\(0xdead\)|DEAD|dead|BURN)|DEAD_SHARES|deadShares|_decimalsOffset|virtual(Shares|Assets|Balance)|VIRTUAL_(SHARES|ASSETS|BALANCE)|MIN_SHARES|MIN_DEPOSIT|initialDeposit|seedDeposit|seedLiquidity|lockedShares|0x000000000000000000000000000000000000dEaD'
SPOT_RE='[.]slot0[[:space:]]*\(|[.](get_dy|calc_withdraw_one_coin|calc_token_amount|get_p)[[:space:]]*\('
TWAP_RE='TWAP|twap|observe[[:space:]]*\(|consult[[:space:]]*\(|price_oracle|ema_price|latestRoundData|secondsAgo'
ANY_SPOT_RE="$SPOT_RE|getReserves[[:space:]]*\(|$BAL_THIS"
NAV_NAME_RE='function[[:space:]]+(update|sync|refresh|report)[A-Za-z]*(Aum|AUM|Nav|NAV|TotalAssets|TotalValue|Valuation|ExchangeRate)'
NAV_NAME_AWK='function[ \t]+(update|sync|refresh|report)[A-Za-z]*(Aum|AUM|Nav|NAV|TotalAssets|TotalValue|Valuation|ExchangeRate)[A-Za-z]*[ \t]*[(]'
ACCESS_AWK='only[A-Za-z]*|[Aa]uth|restricted|[Rr]ole|isKeeper|isOperator|whenAuthorized'

# Reads Solidity file names on stdin; prints file:line: for every external or public, non-view function whose
# name matches the first regex and whose header carries no access modifier (second regex).
_lv_open() {
  { tr '\n' '\0' | xargs -0 env LC_ALL=C awk -v name_re="$1" -v acc_re="$2" '
    FNR == 1 { collecting = 0 }
    {
      line = $0; sub(/[ \t]*\/\/.*$/, "", line)
      if (!collecting) {
        if (line !~ name_re) next
        collecting = 1; hdr = ""; startl = FNR; nl = 0
      }
      hdr = hdr " " line; nl++
      k = index(hdr, "{"); s = index(hdr, ";")
      if (s > 0 && (k == 0 || s < k)) { collecting = 0; next }
      if (k > 0 || nl > 12) {
        collecting = 0
        if (k == 0) next
        h = substr(hdr, 1, k - 1)
        if (h ~ /(external|public)/ && h !~ acc_re && h !~ /[ \t](view|pure)([ \t]|$)/) print FILENAME ":" startl ":"
      }
    }'; } || _lv_mark
}

# Reads file names on stdin; for every market setting that gives a collateral factor above zero prints
# "HIT file:line:" when the same market is also marked deprecated or given a zero supply cap, and
# "OK file:line:" when it is not. "The same market" is the same enclosing brace block (JSON, TypeScript,
# HCL, Solidity), the same indentation parent (YAML), the same table (TOML), or, for the call forms
# setCollateralFactor(X, n) and setSupplyCap(X, 0) or setMintPaused(X, true), the same first argument X.
# Neighbouring markets never count against each other, which a line window cannot guarantee.
_lv_stanza() {
  { tr '\n' '\0' | xargs -0 env LC_ALL=C awk '
    function finish(   i, j, ok, tag, x) {
      for (i = 1; i <= na; i++) {
        ok = 0
        for (j = 1; j <= nb; j++) if (pb_par[j] == pa_par[i]) ok = 1
        tag = "OK "
        if (ok) tag = "HIT "
        print tag cur ":" pa[i] ":"
      }
      for (x in ca) {
        tag = "OK "
        if (x in cb) tag = "HIT "
        print tag cur ":" ca[x] ":"
      }
      na = 0; nb = 0; sp = 0; ip = 0; sec = 0; idc = 0
      delete ca; delete cb
    }
    FNR == 1 {
      finish(); cur = FILENAME; mode = "indent"
      if (FILENAME ~ /[.](json|ts|tsx|js|jsx|mjs|cjs|tf|sol)$/) mode = "brace"
      else if (FILENAME ~ /[.]toml$/) mode = "toml"
    }
    {
      line = $0
      if (line ~ /^[ \t]*(#|\/\/|\*)/) next
      par = 0
      if (mode == "brace") { if (sp > 0) par = stk[sp] }
      else if (mode == "toml") { if (line ~ /^[ \t]*[[]/) sec = FNR; par = sec }
      else if (line !~ /^[ \t]*$/) {
        ind = match(line, /[^ \t]/) - 1
        while (ip > 0 && si[ip] >= ind) ip--
        if (ip > 0) par = sl[ip]
        ip++; si[ip] = ind; sl[ip] = FNR
      }
      if (line ~ /(collateralFactor(Mantissa)?|collateral_factor|ltv|LTV|liquidationThreshold|liquidation_threshold|collateralWeight)[^A-Za-z0-9_=:(]*[:=][ \t]*["]?(0?[.][0-9]*[1-9]|[1-9])/) { pa[++na] = FNR; pa_par[na] = par }
      if (line ~ /(deprecated|isDeprecated|is_deprecated|delisted|sunset|retired|dormant|inactive)[^A-Za-z0-9_=:]*[:=][ \t]*["]?true|(supplyCap|supply_cap|mintCap)[^A-Za-z0-9_=:]*[:=][ \t]*["]?0["]?([^0-9.A-Za-z_]|$)/) { pb[++nb] = FNR; pb_par[nb] = par }
      if (match(line, /setCollateralFactor[(][^,]+,[ \t]*(0?[.][0-9]*[1-9]|[1-9])/)) {
        s = substr(line, RSTART); sub(/^setCollateralFactor[(][ \t]*/, "", s); sub(/[ \t]*,.*$/, "", s); ca[s] = FNR
      }
      if (match(line, /setSupplyCap[(][^,]+,[ \t]*0[ \t]*[)]|setMintPaused[(][^,]+,[ \t]*true[ \t]*[)]/)) {
        s = substr(line, RSTART); sub(/^[A-Za-z_]+[(][ \t]*/, "", s); sub(/[ \t]*,.*$/, "", s); cb[s] = FNR
      }
      if (mode == "brace") {
        n = length(line)
        for (i = 1; i <= n; i++) {
          c = substr(line, i, 1)
          if (c == "{") stk[++sp] = ++idc
          else if (c == "}" && sp > 0) sp--
        }
      }
    }
    END { finish() }'; } || _lv_mark
}

lv_done=0

# A and B. Exchange rate from the raw token balance, and share minting into an empty market.
rate_files="$(_pq_files "$RATE_RE" "${LV_SOL[@]}")"
a_bad=""; a_surface=0; b_bad=""; b_ok=0
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  a_surface=$((a_surface + 1))
  if grep -qE "$BAL_THIS" "$f" 2>/dev/null && ! grep -qE "$ACCT_RE" "$f" 2>/dev/null; then
    a_bad="${a_bad}$(grep -HnIE -e "$BAL_THIS" "$f" 2>/dev/null)"$'\n'
  fi
  if grep -qE "$EMPTY_RE" "$f" 2>/dev/null; then
    if grep -qE "$SEED_RE" "$f" 2>/dev/null; then
      b_ok=$((b_ok + 1))
    else
      b_bad="${b_bad}$(grep -HnIE -e "$EMPTY_RE" "$f" 2>/dev/null)"$'\n'
    fi
  fi
done <<< "$rate_files"
a_bad="$(printf '%s\n' "$a_bad" | grep -v '^$' || true)"
b_bad="$(printf '%s\n' "$b_bad" | grep -v '^$' || true)"

if [[ -n "$a_bad" ]]; then
  lv_done=1
  n=$(printf '%s\n' "$a_bad" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
  record "WARN" "P-394 Balance-derived exchange rate" "$n contract(s) price shares from balanceOf(address(this)) with no internal accounting or virtual offset: a direct token transfer moves the exchange rate" "$(printf '%s\n' "$a_bad" | _pq_show)"
elif [[ "$a_surface" -gt 0 ]]; then
  lv_done=1
  record "PASS" "P-394 Balance-derived exchange rate" "$a_surface exchange-rate or share-price contract(s) and none prices shares from the raw token balance without accounting"
fi

if [[ -n "$b_bad" ]]; then
  lv_done=1
  n=$(printf '%s\n' "$b_bad" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
  record "WARN" "P-394 Empty-market share minting" "$n contract(s) mint the first shares at an initial rate with no locked minimum, dead shares, seed deposit or virtual offset: the first depositor can set the price" "$(printf '%s\n' "$b_bad" | _pq_show)"
elif [[ "$b_ok" -gt 0 ]]; then
  lv_done=1
  record "PASS" "P-394 Empty-market share minting" "$b_ok contract(s) with an empty-supply branch also seed, lock or offset the first shares"
fi

# D and E. Spot prices read without a time-weighted source, and a permissionless total-assets update beside spot reads.
spot_files="$(_pq_files "$SPOT_RE" "${LV_SOL[@]}")"
d_bad=""; d_ok=0
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  if grep -qE "$TWAP_RE" "$f" 2>/dev/null; then
    d_ok=$((d_ok + 1))
  else
    d_bad="${d_bad}$(grep -HnIE -e "$SPOT_RE" "$f" 2>/dev/null)"$'\n'
  fi
done <<< "$spot_files"
nav_files="$(_pq_files "$NAV_NAME_RE" "${LV_SOL[@]}")"
e_bad=""; e_ok=0
if [[ -n "$nav_files" ]]; then
  nav_open="$(printf '%s\n' "$nav_files" | _lv_open "$NAV_NAME_AWK" "$ACCESS_AWK")"
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    f="${line%%:*}"
    if grep -qE "$ANY_SPOT_RE" "$f" 2>/dev/null && ! grep -qE "$TWAP_RE" "$f" 2>/dev/null; then
      e_bad="${e_bad}${line}"$'\n'
    else
      e_ok=$((e_ok + 1))
    fi
  done <<< "$nav_open"
fi
d_bad="$(printf '%s\n%s\n' "$d_bad" "$e_bad" | grep -v '^$' || true)"
if [[ -n "$d_bad" ]]; then
  lv_done=1
  n=$(printf '%s\n' "$d_bad" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
  record "WARN" "P-394 Spot-price valuation" "$n contract(s) value assets from a Uniswap V3 slot0 or Curve quote with no TWAP, or let anyone update total assets beside spot reads: one trade inside the same transaction moves the valuation" "$(printf '%s\n' "$d_bad" | _pq_show)"
elif [[ "$d_ok" -gt 0 || "$e_ok" -gt 0 || -n "$nav_files" ]]; then
  lv_done=1
  record "PASS" "P-394 Spot-price valuation" "Spot reads are paired with a time-weighted source, and total-assets updates are access-controlled or read no spot value"
fi

# C. A market that still counts as collateral in configuration while it is marked deprecated or has a zero supply cap.
cf_files="$(_pq_files 'collateralFactor|collateral_factor|ltv|LTV|liquidationThreshold|liquidation_threshold|collateralWeight|setCollateralFactor' --include='*.sol' --include='*.ts' --include='*.js' --include='*.json' --include='*.yml' --include='*.yaml' --include='*.toml' --include='*.tf')"
if [[ -n "$cf_files" ]]; then
  cf_out="$(printf '%s\n' "$cf_files" | _lv_stanza)"
  cf_bad="$(printf '%s\n' "$cf_out" | grep '^HIT ' | cut -c5- || true)"
  cf_ok="$(printf '%s\n' "$cf_out" | grep -c '^OK ' || true)"
  if [[ -n "$cf_bad" ]]; then
    lv_done=1
    n=$(printf '%s\n' "$cf_bad" | wc -l | tr -d ' ')
    record "WARN" "P-394 Collateral on retired market" "$n market setting(s) keep a collateral factor above zero next to a deprecated flag or a zero supply cap: a dormant market stays borrowable-against and its supply index can be inflated" "$(printf '%s\n' "$cf_bad" | _pq_show)"
  elif [[ "${cf_ok:-0}" -gt 0 ]]; then
    lv_done=1
    record "PASS" "P-394 Collateral on retired market" "$cf_ok collateral-factor setting(s) and none sits beside a deprecated flag or a zero supply cap"
  fi
fi

if _lv_failed; then
  record "WARN" "P-394 Lending fork valuation" "A file could not be parsed (awk failed); findings above may be incomplete"
elif [[ "$lv_done" -eq 0 ]]; then
  record "SKIP" "P-394 Lending fork valuation" "No lending, vault or valuation code found"
fi
[[ -z "$_LV_FAIL" ]] || rm -f "$_LV_FAIL"
