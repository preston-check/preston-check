#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-392
name: Mint Amount Trust
description: Finds public or external mint, issue and credit paths (Solidity, Rust, Move, Go) that take the amount from the caller or an off-chain signer and show no cap, rate limit, payment, collateral or supply invariant anywhere in the function, and KMS signing keys in infrastructure code that belong to a mint or service role with no condition, approval or limit. A minter whose amount is unbounded turns one stolen key into unlimited supply.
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
frameworks: OWASP-SC-Top-10:2025:SC03, OWASP-SC-Top-10:2025:SC01, CCSS:9.0
cwe: 1284
tags: incident-2026,defi-bridge
false_positive_rate: medium
performance_class: fast
origin: Resolv USR incident of 2026-03-22 (about $25M), as reported: a compromised SERVICE_ROLE KMS key supplied the amount and $100-300K of USDC minted about 80M USR; the Ostium compromised-oracle-signer incident of 2026-07 is reported to have the same shape, with no post-mortem relied on here.
PRESTON_META

echo "P-392: Mint Amount Trust"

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
_MT_FAIL="$(mktemp "${TMPDIR:-/tmp}/preston-p392.XXXXXX" 2>/dev/null)" || _MT_FAIL=""
_mt_mark() { [[ -n "$_MT_FAIL" ]] && printf 'x\n' >> "$_MT_FAIL"; return 0; }
_mt_failed() { [[ -z "$_MT_FAIL" || -s "$_MT_FAIL" ]]; }
[[ "$(printf 'a\n' | LC_ALL=C awk '{ print }' 2>/dev/null)" == "a" ]] || _mt_mark

# Words that show the amount is bounded or backed inside the function: a cap or limit, a rate or period, a
# supply or collateral invariant, an on-chain price, a payment pulled from the caller, a burn, or a Merkle leaf.
# A bare "cap" is deliberately not a bound: Move's mint_cap and mint_with_cap are capabilities, not limits.
MT_BOUND='max|mintcap|supplycap|dailycap|totalcap|supply_cap|daily_cap|total_cap|capped|(^|[^a-z_])cap([^a-z]|$)|limit|quota|ceiling|throttle|budget|daily|epoch|per.?(day|period|block|tx)|window|cooldown|ratio|collateral|backing|reserve|oracle|price|convertto|preview|transferfrom|msg[.]value|totalassets|merkle|burn|deposit|amount[a-z_]*[ \t]*<=?[ \t]*[a-z_(0-9]'

# Reads source file names on stdin. For each function whose header names an amount parameter, whose body
# mints, and which is publicly reachable, prints "OK file:line:" when the function shows a bound and
# "BAD file:line:" when it does not. Arguments: function-start, amount-parameter, mint-call, visibility and
# private-function regexes (the last two may be empty). Functions are cut by brace matching, at most 80 lines.
_mt_scan() {
  { tr '\n' '\0' | xargs -0 env LC_ALL=C awk -v start_re="$1" -v amt_re="$2" -v mint_re="$3" -v vis_re="$4" -v priv_re="$5" -v bound_re="$MT_BOUND" '
    function consume(s,   t, o, c) {
      t = s; o = gsub(/[{]/, "{", t)
      t = s; c = gsub(/[}]/, "}", t)
      if (o > 0) opened = 1
      depth += o - c
    }
    function judge(   h, k, lt) {
      k = index(txt, "{")
      h = (k > 0) ? substr(txt, 1, k - 1) : txt
      if (priv_re != "" && h ~ priv_re) return
      if (vis_re != "" && h !~ vis_re) return
      if (h ~ /[ \t](view|pure)([ \t]|$)/) return
      if (h !~ amt_re) return
      if (txt !~ mint_re) return
      lt = tolower(txt)
      if (capped || lt ~ bound_re) { print "OK " cur ":" startl ":"; return }
      print "BAD " cur ":" startl ":"
    }
    FNR == 1 { state = 0; capped = 0; cur = FILENAME }
    {
      line = $0
      sub(/[ \t]*\/\/.*$/, "", line)
      if (line ~ /ERC20Capped/) capped = 1
      if (state == 0) {
        if (line !~ start_re) next
        state = 1; txt = ""; startl = FNR; opened = 0; depth = 0; nl = 0
      }
      txt = txt " " line; nl++
      if (!opened && index(line, ";") > 0 && index(line, "{") == 0) { state = 0; next }
      consume(line)
      if (opened && depth <= 0) { judge(); state = 0 }
      else if (nl > 80) state = 0
    }
  '; } || _mt_mark
}

mt_out=""
mt_add() { mt_out="${mt_out}${1}"$'\n'; }

# Solidity.
sol_f="$(_pq_files '_mint[[:space:]]*\(|\.mint[[:space:]]*\(|_issue[[:space:]]*\(|_credit[[:space:]]*\(|totalSupply[[:space:]]*\+=' --include='*.sol')"
if [[ -n "$sol_f" ]]; then
  mt_add "$(printf '%s\n' "$sol_f" | _mt_scan \
    '^[ \t]*function[ \t]+[A-Za-z0-9_]+' \
    'uint[0-9]*([[][]])?[ \t]+((calldata|memory)[ \t]+)?[A-Za-z_]*([Aa]mount|[Ss]hares|[Qq]uantity|[Qq]ty|[Ww]ad)[A-Za-z_]*[ \t]*[,)]' \
    '_mint[ \t]*[(]|[.]mint[ \t]*[(]|_issue[ \t]*[(]|_credit[ \t]*[(]|totalSupply[ \t]*[+]=' \
    '(external|public)' '(internal|private)')"
fi

# Rust (Solana, CosmWasm, bridge programs).
rs_f="$(_pq_files 'mint_to|MintTo|token::mint|mint_tokens|Mint[[:space:]]*\{|\.mint[[:space:]]*\(|MsgMint' --include='*.rs')"
if [[ -n "$rs_f" ]]; then
  mt_add "$(printf '%s\n' "$rs_f" | _mt_scan \
    '^[ \t]*(pub[ \t]*([(][a-z]+[)])?[ \t]+)?(async[ \t]+)?fn[ \t]+[A-Za-z0-9_]+' \
    '[A-Za-z_]*(amount|shares|quantity|qty)[A-Za-z_]*[ \t]*:[ \t]*(u64|u128|u32|i64|i128|Uint128|Uint256|U256)' \
    'mint_to|MintTo|token::mint|mint_tokens|Mint[ \t]*[{]|[.]mint[ \t]*[(]|MsgMint' \
    '(^|[ \t])pub([ \t(]|$)' '')"
fi

# Move.
mv_f="$(_pq_files 'coin::mint|mint_with_cap|fungible_asset::mint|mint_to|mint[<(]' --include='*.move')"
if [[ -n "$mv_f" ]]; then
  mt_add "$(printf '%s\n' "$mv_f" | _mt_scan \
    '^[ \t]*((public|entry|friend)[ \t]+)*fun[ \t]+[A-Za-z0-9_]+' \
    '[A-Za-z_]*(amount|shares|quantity)[A-Za-z_]*[ \t]*:[ \t]*u(64|128|256)' \
    'coin::mint|mint_with_cap|fungible_asset::mint|mint_to|mint[<(]' \
    '(public|entry)' '')"
fi

# Go (Cosmos SDK modules, bridge relayers).
go_f="$(_pq_files 'MintCoins|\.Mint[[:space:]]*\(|mintCoins|\.mint[[:space:]]*\(' --include='*.go')"
if [[ -n "$go_f" ]]; then
  mt_add "$(printf '%s\n' "$go_f" | _mt_scan \
    '^func[ \t]+([(][^)]*[)][ \t]*)?[A-Za-z0-9_]+' \
    '[A-Za-z_]*([Aa]mount|[Ss]hares|[Qq]uantity)[A-Za-z_]*[ \t]+([*]?big[.]Int|u?int(64|32)?|sdk[.]Int|sdkmath[.]Int|math[.]Int|sdk[.]Coins?)' \
    'MintCoins|[.]Mint[ \t]*[(]|mintCoins|[.]mint[ \t]*[(]' \
    '^[ \t]*func[ \t]+([(][^)]*[)][ \t]*)?[A-Z]' '')"
fi

mt_bad="$(printf '%s\n' "$mt_out" | grep '^BAD ' | cut -c5- || true)"
mt_ok="$(printf '%s\n' "$mt_out" | grep -c '^OK ' || true)"
mt_done=0

if [[ -n "$mt_bad" ]]; then
  mt_done=1
  n=$(printf '%s\n' "$mt_bad" | wc -l | tr -d ' ')
  record "WARN" "P-392 Mint amount bound" "$n mint path(s) take the amount from the caller or a signer with no cap, rate limit, payment, collateral or supply invariant in the function: one stolen key or forged message mints without limit" "$(printf '%s\n' "$mt_bad" | _pq_show)"
elif [[ "${mt_ok:-0}" -gt 0 ]]; then
  mt_done=1
  record "PASS" "P-392 Mint amount bound" "$mt_ok mint path(s) take an amount and each shows a cap, rate limit, payment, collateral or supply invariant"
fi

# Infrastructure: a KMS signing key or grant that belongs to a mint or service role and states no condition,
# approval or limit. KMS cannot inspect the amount being signed, so the bound has to be stated somewhere.
SIGN_RE='kms:Sign|kms:\*|SIGN_VERIFY|aws_kms_key|aws_kms_grant|google_kms_crypto_key|azurerm_key_vault_key'
MINT_ROLE_RE='(^|[^a-z])(mint|minter|minting)([^a-z]|$)|service_role'
LIMIT_RE='condition|kms:ViaService|aws:PrincipalArn|aws:SourceArn|approval|quorum|threshold|dual.?control|four.?eyes|mint.?(limit|cap)|max.?mint|daily.?limit|per.?tx'
iac_bad=""
iac_ok=0
iac_files="$(_pq_files -i "$MINT_ROLE_RE" --include='*.tf' --include='*.tfvars' --include='*.hcl' --include='*.yml' --include='*.yaml' --include='*.json')"
while IFS= read -r f; do
  [[ -n "$f" ]] || continue
  grep -qE "$SIGN_RE" "$f" 2>/dev/null || continue
  if grep -qiE "$LIMIT_RE" "$f" 2>/dev/null; then
    iac_ok=$((iac_ok + 1))
  else
    iac_bad="${iac_bad}$(grep -HnIE -e "$SIGN_RE" "$f" 2>/dev/null)"$'\n'
  fi
done <<< "$iac_files"
iac_bad="$(printf '%s\n' "$iac_bad" | grep -v '^$' || true)"
if [[ -n "$iac_bad" ]]; then
  mt_done=1
  n=$(printf '%s\n' "$iac_bad" | cut -d: -f1 | sort -u | wc -l | tr -d ' ')
  record "WARN" "P-392 Mint signer policy" "$n infrastructure file(s) define a KMS signing key or grant for a mint or service role with no condition, approval or limit: whoever reaches the key authorises any mint amount" "$(printf '%s\n' "$iac_bad" | _pq_show)"
elif [[ "$iac_ok" -gt 0 ]]; then
  mt_done=1
  record "PASS" "P-392 Mint signer policy" "$iac_ok infrastructure file(s) tie a mint or service-role signing key to a condition, approval or limit"
fi

if _mt_failed; then
  record "WARN" "P-392 Mint amount trust" "A file could not be parsed (awk failed); findings above may be incomplete"
elif [[ "$mt_done" -eq 0 ]]; then
  record "SKIP" "P-392 Mint amount trust" "No mint or issuance paths found"
fi
[[ -z "$_MT_FAIL" ]] || rm -f "$_MT_FAIL"
