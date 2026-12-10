# shellcheck shell=bash
###############################################################################
# tests/lib/test_supply_chain_ci_checks.sh — Behavioural tests for the
# CI / supply-chain incident family (P-560..P-566)
#
# Relies on assert, assert_contains, assert_warns/assert_passes/assert_fails/
# assert_skips and run_check_output from run-tests.sh and _check_harness.sh
# (loaded first). P-567 was not written: provenance without intent is the
# branch-push publish case P-562 already covers, extended there to
# attest-build-provenance, slsa-github-generator and --provenance.
#
# Three fixture trees under testdata/ (not tests/, which the checks exclude):
#   sc-bad     every check has something to find. Workflow fixtures sit under
#              testdata/sc-bad/.github/workflows/, nested, so GitHub never runs them.
#   sc-clean   the handled counterpart, plus the look-alikes that cause false
#              positives in this domain (a labeler on pull_request_target that
#              checks out the base branch, env-mediated PR titles, SHA-pinned
#              actions, a local reusable workflow with secrets inherit, emoji
#              and Persian text with joiners, a byte order mark) and a tests/
#              directory using the flagged patterns on purpose
#   sc-empty   prose only
###############################################################################

echo "--- Supply-chain CI check tests ---"

source "$ROOT/lib/check_metadata.sh"

SC_CHECKS="$ROOT/checks"
SC_BAD="$ROOT/testdata/sc-bad"
SC_CLEAN="$ROOT/testdata/sc-clean"
SC_EMPTY="$ROOT/testdata/sc-empty"

SC_IDS="560 561 562 563 564 565 566"

sc() { ls "$SC_CHECKS"/"$1"-*.sh | head -1; }

# sc_assert_quiet <description> <check_file> <fixture_dir>
# No WARN and no FAIL: the false-positive guard.
sc_assert_quiet() {
  local desc="$1" check_file="$2" fixture="$3" out bad
  out=$(run_check_output "$check_file" "$fixture")
  bad=$(printf '%s\n' "$out" | grep -E '^RESULT:(WARN|FAIL):' || true)
  if [[ -z "$bad" ]]; then
    PASS=$((PASS+1)); echo "  PASS: $desc"
  else
    FAIL=$((FAIL+1)); FAIL_NAMES+=("$desc"); echo "  FAIL: $desc"
    printf '%s\n' "$bad" | sed 's/^/      /'
  fi
}

# sc_full <check_file> <fixture_dir>
# One REC:status|label|detail line per record() call, followed by one FND:<finding>
# line per finding, exactly as the check emitted them.
sc_full() {
  _HARNESS_FIXTURE="$2" _HARNESS_CHECK="$1" bash --noprofile --norc <<'SCFULL' 2>/dev/null
unset -f grep 2>/dev/null || true
record() { printf 'REC:%s|%s|%s\n' "$1" "$2" "$3"; [[ -n "${4:-}" ]] && printf '%s\n' "$4" | sed 's/^/FND:/'; return 0; }
SOURCE_DIR="$_HARNESS_FIXTURE"
source "$_HARNESS_CHECK"
SCFULL
}

# sc_block <full_output> <status> <label fragment>: the finding lines of the matching record.
sc_block() {
  printf '%s\n' "$1" | awk -v st="$2" -v lb="$3" '
    /^REC:/ { on = (index($0, "REC:" st "|") == 1 && index($0, lb) > 0); next }
    /^FND:/ { if (on) print substr($0, 5) }'
}

# sc_has <haystack> <needle>: yes or no.
sc_has() { [[ "$1" == *"$2"* ]] && echo yes || echo no; }

# ---------------------------------------------------------------------------
# Structure: the shared helper block is byte-identical in every check, and the
# metadata contract holds.
# ---------------------------------------------------------------------------
ref_file="$(ls "$SC_CHECKS"/361-*.sh | head -1)"
ref_sum="$(sed -n '/# --- pqc-common:begin/,/# --- pqc-common:end/p' "$ref_file" | sed '1d;$d' | cksum)"
assert_true "the reference helper body in P-361 is non-empty" \
  "$([[ -n "$(sed -n '/# --- pqc-common:begin/,/# --- pqc-common:end/p' "$ref_file" | sed '1d;$d')" ]] && echo true || echo false)"

for n in $SC_IDS; do
  f="$(sc $n)"
  sum="$(sed -n '/# --- scan-common:begin/,/# --- scan-common:end/p' "$f" | sed '1d;$d' | cksum)"
  assert "P-$n shared helper body is identical to P-361's" "$sum" "$ref_sum"
  assert "P-$n begin marker carries the family wording" \
    "$(grep -c '^# --- scan-common:begin (byte-identical in every incident-family check; the family test enforces it)$' "$f" | tr -d ' ')" "1"
  assert "P-$n end marker is present" "$(grep -c '^# --- scan-common:end$' "$f" | tr -d ' ')" "1"
done

for n in $SC_IDS; do
  parse_check_metadata "$(sc $n)"
  assert "P-$n id matches its filename"          "$META_ID" "P-$n"
  assert "P-$n is tagged incident-2026"          "$([[ ",$META_TAGS," == *,incident-2026,* ]] && echo yes || echo no)" "yes"
  assert "P-$n is tagged supply-chain-ci"        "$([[ ",$META_TAGS," == *,supply-chain-ci,* ]] && echo yes || echo no)" "yes"
  assert "P-$n is a core-tier static-grep check" "$META_RUNTIME_CLASS" "static-grep"
  assert "P-$n is free tier, any language"       "$META_MIN_TIER/$META_LANGUAGES" "free/any"
  assert "P-$n is version 1.0.0 added in 1.9.0"  "$META_VERSION/$META_ADDED_IN" "1.0.0/1.9.0"
  assert "P-$n declares framework controls"      "$([[ -n "$META_FRAMEWORKS" ]] && echo yes || echo no)" "yes"
  assert "P-$n declares a CWE"                   "$([[ -n "$META_CWE" ]] && echo yes || echo no)" "yes"
  assert "P-$n origin says where the incident was reported" \
    "$([[ "$META_ORIGIN" == *eported* ]] && echo yes || echo no)" "yes"
done

# ---------------------------------------------------------------------------
# Static rules every check must follow: portable constructs only, labels that
# name the check, and findings built by the location-only formatter.
# ---------------------------------------------------------------------------
for n in $SC_IDS; do
  f="$(sc $n)"
  bad_labels=$(grep -oE 'record "(PASS|WARN|FAIL|SKIP)" "[^"]*"' "$f" | grep -vcE "\"P-$n " || true)
  assert "P-$n every record label starts with 'P-$n '" "$bad_labels" "0"

  # A record() call that builds its findings argument from matched lines must use _pq_show.
  bypass=$(grep -E 'record "(WARN|FAIL)"' "$f" | grep -vc '_pq_show' || true)
  assert "P-$n every WARN or FAIL record builds findings through _pq_show" "$bypass" "0"
  nonprintf=$(grep -E 'record "(WARN|FAIL)"' "$f" | grep -vcE '"\$\(printf .%s\\n. "\$[A-Za-z_]+" \| _pq_show\)"$' || true)
  assert "P-$n findings argument is exactly the printf-into-_pq_show form" "$nonprintf" "0"

  forbidden=$(grep -nE '(^|[[:space:]])grep[[:space:]]+-[A-Za-z]*P|mapfile|readarray|(declare|local|typeset)[[:space:]]+-A|(^|[;&|[:space:]])sed[[:space:]]+-i|\\b|\\<|\\>|[$][{][A-Za-z_]+(\^\^|,,)[}]|^[[:space:]]*eval[[:space:]]|[;&|][[:space:]]*eval[[:space:]]' "$f" | grep -v '^[0-9]*:[[:space:]]*#' | wc -l | tr -d ' ')
  assert "P-$n uses no grep -P, mapfile, associative array, sed -i, \\b, case conversion or eval" "$forbidden" "0"
done

# ---------------------------------------------------------------------------
# Bad tree: every check finds something, at the expected status.
# ---------------------------------------------------------------------------
assert_fails "P-560 bad: pull_request_target checks out the fork head with a secret" "$(sc 560)" "$SC_BAD" "Untrusted checkout"
assert_warns "P-560 bad: workflow_run checks out the triggering head"                "$(sc 560)" "$SC_BAD" "Untrusted checkout"
assert_warns "P-560 bad: PR title and head_ref interpolated into run"                "$(sc 560)" "$SC_BAD" "Untrusted expression"

assert_warns "P-561 bad: tag and branch references to third-party actions"           "$(sc 561)" "$SC_BAD" "Mutable action references"
assert_warns "P-561 bad: toJSON(secrets) and secrets inherit into an external call"  "$(sc 561)" "$SC_BAD" "secret exposure"
assert_warns "P-561 bad: no permissions block and permissions write-all"             "$(sc 561)" "$SC_BAD" "token permissions"

assert_warns "P-562 bad: id-token write on an untrusted trigger and shared cache"    "$(sc 562)" "$SC_BAD" "OIDC token"
assert_warns "P-562 bad: publish and attest on a bare branch push"                   "$(sc 562)" "$SC_BAD" "Publish on branch push"
assert_warns "P-562 bad: NPM_TOKEN referenced from a workflow"                       "$(sc 562)" "$SC_BAD" "Long-lived registry tokens"

assert_warns "P-563 bad: preinstall pipes a download into a shell"                   "$(sc 563)" "$SC_BAD" "Lifecycle scripts"
assert_warns "P-563 bad: lockfile with no ignore-scripts and no release-age delay"   "$(sc 563)" "$SC_BAD" "Install-time hardening"
assert_warns "P-563 bad: build.rs opens a TCP connection"                            "$(sc 563)" "$SC_BAD" "Rust build scripts"
assert_warns "P-563 bad: setup.py opens a URL"                                       "$(sc 563)" "$SC_BAD" "Python setup scripts"

assert_warns "P-564 bad: Claude Code settings with a command hook"                   "$(sc 564)" "$SC_BAD" "Agent hooks"
assert_warns "P-564 bad: VS Code task that runs on folder open"                      "$(sc 564)" "$SC_BAD" "IDE tasks"
assert_warns "P-564 bad: dev container postCreateCommand pipes curl into bash"       "$(sc 564)" "$SC_BAD" "Dev container"
assert_fails "P-564 bad: zero-width, bidi and tag characters in rules files"         "$(sc 564)" "$SC_BAD" "Hidden Unicode"

assert_warns "P-565 bad: curl and process-substitution installers"                   "$(sc 565)" "$SC_BAD" "Pipe-to-shell"
assert_warns "P-565 bad: third-party tap, npx -y, global npm, go install latest, git pip" "$(sc 565)" "$SC_BAD" "Unpinned bootstrap"
assert_warns "P-565 bad: archive download with no checksum or signature step"        "$(sc 565)" "$SC_BAD" "checksum or signature"

assert_warns "P-566 bad: AI agent on issue_comment and pull_request_target with secrets" "$(sc 566)" "$SC_BAD" "AI agent"

# Which lines, not just which status: the findings name the right files and skip the look-alikes.
out560="$(sc_full "$(sc 560)" "$SC_BAD")"
assert "P-560 FAIL names the pull_request_target workflow" \
  "$(sc_has "$(sc_block "$out560" FAIL "Untrusted checkout")" "pr-preview.yml:11")" "yes"
assert "P-560 WARN names the workflow_run workflow" \
  "$(sc_has "$(sc_block "$out560" WARN "Untrusted checkout")" "ci-report.yml:14")" "yes"
blk="$(sc_block "$out560" WARN "Untrusted expression")"
assert "P-560 flags the PR title and head_ref lines" \
  "$([[ "$blk" == *greeter.yml:11* && "$blk" == *greeter.yml:13* ]] && echo yes || echo no)" "yes"
assert "P-560 does not flag github.run_number on the line between them" "$(sc_has "$blk" "workflows/greeter.yml:14")" "no"
assert "P-560 reads a CRLF (Windows-authored) workflow: the title line after a blank CRLF line is flagged" \
  "$(sc_has "$blk" "windows-greeter.yml:14")" "yes"

out561="$(sc_full "$(sc 561)" "$SC_BAD")"
blk="$(sc_block "$out561" WARN "Mutable action references")"
assert "P-561 flags the tag, the branch and the reusable-workflow tag" \
  "$([[ "$blk" == *build.yml:10* && "$blk" == *build.yml:11* && "$blk" == *build.yml:15* ]] && echo yes || echo no)" "yes"
assert "P-561 does not flag first-party actions/checkout@v4" "$(sc_has "$blk" "build.yml:9")" "no"
assert "P-561 reports exactly four third-party references (three in build.yml, one agent action)" \
  "$(sc_has "$out561" "REC:WARN|P-561 Mutable action references|4 third-party")" "yes"
blk="$(sc_block "$out561" WARN "token permissions")"
assert "P-561 flags the workflow with permissions write-all" "$(sc_has "$blk" "admin.yml:3")" "yes"

out562="$(sc_full "$(sc 562)" "$SC_BAD")"
blk="$(sc_block "$out562" WARN "OIDC token")"
assert "P-562 flags id-token write on a pull_request workflow" "$(sc_has "$blk" "preview-deploy.yml:7")" "yes"
assert "P-562 flags the release job that restores a cache a pull_request_target workflow writes" \
  "$(sc_has "$blk" "release.yml:12")" "yes"
blk="$(sc_block "$out562" WARN "Publish on branch push")"
assert "P-562 flags npm publish and attest-build-provenance on a branch push" \
  "$([[ "$blk" == *release.yml:20* && "$blk" == *attest.yml:15* ]] && echo yes || echo no)" "yes"

out563="$(sc_full "$(sc 563)" "$SC_BAD")"
blk="$(sc_block "$out563" WARN "Lifecycle scripts")"
assert "P-563 flags the inline preinstall and the postinstall that calls a fetching script" \
  "$([[ "$blk" == *package.json:6* && "$blk" == *package.json:7* ]] && echo yes || echo no)" "yes"
assert "P-563 does not flag the build script" "$(sc_has "$blk" "package.json:8")" "no"

out564="$(sc_full "$(sc 564)" "$SC_BAD")"
blk="$(sc_block "$out564" FAIL "Hidden Unicode")"
assert "P-564 names the three rules files with hidden characters" \
  "$([[ "$blk" == *CLAUDE.md:3* && "$blk" == *AGENTS.md:3* && "$blk" == *style.mdc:4* ]] && echo yes || echo no)" "yes"

out565="$(sc_full "$(sc 565)" "$SC_BAD")"
blk="$(sc_block "$out565" WARN "Pipe-to-shell")"
assert "P-565 flags README, Dockerfile, Makefile and shell script installers" \
  "$([[ "$blk" == *README.md:5* && "$blk" == *README.md:6* && "$blk" == *Dockerfile:2* && "$blk" == *Makefile:2* && "$blk" == *bootstrap.sh:3* ]] && echo yes || echo no)" "yes"
blk="$(sc_block "$out565" WARN "Unpinned bootstrap")"
assert "P-565 flags tap, brew install, npx, npm -g, go install and git pip (README lines 7 to 12)" \
  "$([[ "$blk" == *README.md:7* && "$blk" == *README.md:8* && "$blk" == *README.md:9* && "$blk" == *README.md:10* && "$blk" == *README.md:11* && "$blk" == *README.md:12* ]] && echo yes || echo no)" "yes"

# Parser fidelity: what GitHub actually expands, and what the helper's path filter must not hide.
blk="$(sc_block "$out560" WARN "Untrusted expression")"
assert "P-560 flags an expression on a # line inside a run block (GitHub expands it before the shell sees it)" \
  "$(sc_has "$blk" "comment-and-quoted.yml:12")" "yes"
assert "P-560 flags an expression on the continuation line of a quoted multi-line run" \
  "$(sc_has "$blk" "comment-and-quoted.yml:15")" "yes"
assert "P-560 flags an expression after a quoted run key" "$(sc_has "$blk" "comment-and-quoted.yml:16")" "yes"
assert "P-560 reads a composite action kept under .github/actions/test/" \
  "$(sc_has "$blk" ".github/actions/test/action.yml:6")" "yes"
assert "P-561 flags toJSON(secrets) on a # line inside a run block" \
  "$(sc_has "$(sc_block "$out561" WARN "secret exposure")" "comment-and-quoted.yml:18")" "yes"
blk="$(sc_block "$out562" WARN "OIDC token")"
assert "P-562 treats workflow-level permissions: write-all as id-token write" "$(sc_has "$blk" "oidc-writeall.yml:5")" "yes"
assert "P-562 reads id-token: write inside a job-level flow mapping" "$(sc_has "$blk" "oidc-flow.yml:10")" "yes"
assert "P-562 treats job-level permissions: write-all as id-token write" "$(sc_has "$blk" "oidc-job-writeall.yml:10")" "yes"
assert "P-562 reads a publish step written with a quoted run key" \
  "$(sc_has "$(sc_block "$out562" WARN "Publish on branch push")" "publish-quoted.yml:11")" "yes"

out566="$(sc_full "$(sc 566)" "$SC_BAD")"
blk="$(sc_block "$out566" WARN "AI agent")"
assert "P-566 does not count allowed_non_write_users as a gate (it opens the trigger to outsiders)" \
  "$(sc_has "$blk" "claude-open.yml:11")" "yes"
assert "P-566 does not count author_association that appears only in env as a gate" \
  "$(sc_has "$blk" "claude-assoc-env.yml:13")" "yes"
assert "P-566 reads an agent started from a quoted run key" "$(sc_has "$blk" "claude-quoted.yml:11")" "yes"

out563="$(sc_full "$(sc 563)" "$SC_BAD")"
blk="$(sc_block "$out563" WARN "Install-time hardening")"
assert "P-563 is not satisfied by ignore-scripts=false, min-release-age=0 or a commented guard" \
  "$(sc_has "$blk" "package-lock.json:1")" "yes"

# ---------------------------------------------------------------------------
# Clean tree: the handled counterpart passes where there is a PASS path...
# ---------------------------------------------------------------------------
assert_passes "P-560 clean: base-branch checkout, env-mediated title"               "$(sc 560)" "$SC_CLEAN" "Untrusted checkout"
assert_passes "P-560 clean: no attacker text in a run body"                          "$(sc 560)" "$SC_CLEAN" "Untrusted expression"
assert_passes "P-561 clean: SHA-pinned, first-party and local references"            "$(sc 561)" "$SC_CLEAN" "Mutable action references"
assert_passes "P-561 clean: local reusable workflow with secrets inherit"            "$(sc 561)" "$SC_CLEAN" "secret exposure"
assert_passes "P-561 clean: every job has a permissions block"                       "$(sc 561)" "$SC_CLEAN" "token permissions"
assert_passes "P-562 clean: id-token only on a tag-triggered, environment-gated job" "$(sc 562)" "$SC_CLEAN" "OIDC token"
assert_passes "P-562 clean: publish and attest on a tag with an environment"         "$(sc 562)" "$SC_CLEAN" "Publish on branch push"
assert_passes "P-562 clean: NPM_REGISTRY_URL is not a registry token"                "$(sc 562)" "$SC_CLEAN" "Long-lived registry tokens"
assert_passes "P-563 clean: husky and patch-package are not remote code"             "$(sc 563)" "$SC_CLEAN" "Lifecycle scripts"
assert_passes "P-563 clean: .npmrc sets ignore-scripts and min-release-age"          "$(sc 563)" "$SC_CLEAN" "Install-time hardening"
assert_passes "P-563 clean: a URL in a build.rs comment is not network use"          "$(sc 563)" "$SC_CLEAN" "Rust build scripts"
assert_passes "P-563 clean: a URL in a setup.py comment is not network use"          "$(sc 563)" "$SC_CLEAN" "Python setup scripts"
assert_passes "P-564 clean: settings without hooks"                                  "$(sc 564)" "$SC_CLEAN" "Agent hooks"
assert_passes "P-564 clean: runOn default and a commented folderOpen"                "$(sc 564)" "$SC_CLEAN" "IDE tasks"
assert_passes "P-564 clean: curl in a lifecycle command is checksummed, not piped"   "$(sc 564)" "$SC_CLEAN" "Dev container"
assert_passes "P-564 clean: emoji joiner, Persian ZWNJ, BOM and a tests/ rules file" "$(sc 564)" "$SC_CLEAN" "Hidden Unicode"
assert_passes "P-565 clean: verified, pinned and official forms"                     "$(sc 565)" "$SC_CLEAN" "Pipe-to-shell"
assert_passes "P-565 clean: pinned versions, hashes and commit SHAs"                 "$(sc 565)" "$SC_CLEAN" "Unpinned bootstrap"
assert_passes "P-565 clean: the download is followed by sha256sum -c"                "$(sc 565)" "$SC_CLEAN" "checksum or signature"
assert_passes "P-566 clean: gated, manual and agent-free workflows"                  "$(sc 566)" "$SC_CLEAN" "AI agent"

# ...and, for every check, raises nothing at all. This is the false-positive guard.
for n in $SC_IDS; do
  sc_assert_quiet "P-$n clean tree raises no WARN or FAIL" "$(sc $n)" "$SC_CLEAN"
done

out563c="$(sc_full "$(sc 563)" "$SC_CLEAN")"
assert "P-563 PASS names the guard by file:line, never by the text of the line" \
  "$(sc_has "$out563c" "REC:PASS|P-563 Install-time hardening|An ignore-scripts setting or a release-age delay is configured (.npmrc:1)")" "yes"

# The clean tree is only meaningful if its look-alikes are really there: the zero-width
# space that tests/ excludes, the emoji joiner, the Persian joiner and the byte order mark.
zwsp="$(printf '\xe2\x80\x8b')"; zwj="$(printf '\xe2\x80\x8d')"; zwnj="$(printf '\xe2\x80\x8c')"; bom="$(printf '\xef\xbb\xbf')"
assert "clean fixture: tests/ rules file holds a zero-width space" \
  "$(LC_ALL=C grep -c "$zwsp" "$SC_CLEAN/tests/fixtures/rules/CLAUDE.md" | tr -d ' ')" "1"
assert "clean fixture: AGENTS.md holds an emoji joiner and a Persian joiner" \
  "$(LC_ALL=C grep -c "$zwj" "$SC_CLEAN/AGENTS.md" | tr -d ' ')/$(LC_ALL=C grep -c "$zwnj" "$SC_CLEAN/AGENTS.md" | tr -d ' ')" "1/1"
assert "clean fixture: .cursorrules starts with a byte order mark" \
  "$([[ "$(head -c 3 "$SC_CLEAN/.cursorrules")" == "$bom" ]] && echo yes || echo no)" "yes"
assert "clean fixture: tests/ holds a postinstall that pipes curl into sh" \
  "$(grep -c 'curl.*| sh' "$SC_CLEAN/tests/fixtures/evil/package.json" | tr -d ' ')" "1"

# ---------------------------------------------------------------------------
# Empty tree: prose only means nothing to report.
# ---------------------------------------------------------------------------
assert "empty fixture holds only a README" "$(find "$SC_EMPTY" -type f | wc -l | tr -d ' ')/$(basename "$(find "$SC_EMPTY" -type f | head -1)")" "1/README.md"
for n in $SC_IDS; do
  assert_skips "P-$n empty tree: not applicable" "$(sc $n)" "$SC_EMPTY"
  sc_assert_quiet "P-$n empty tree raises no WARN or FAIL" "$(sc $n)" "$SC_EMPTY"
done

# ---------------------------------------------------------------------------
# Path handling: exclusion is by path relative to the scan root, and paths with
# spaces survive every loop.
# ---------------------------------------------------------------------------
tmp_root=$(mktemp -d)
mkdir -p "$tmp_root/test/my app"
cp -R "$SC_BAD"/. "$tmp_root/test/my app/"
assert_fails "P-560 still fires when the repository lives under a /test/ directory with a space" \
  "$(sc 560)" "$tmp_root/test/my app" "Untrusted checkout"
assert_warns "P-562 handles a scan root containing a space"                    "$(sc 562)" "$tmp_root/test/my app" "OIDC token"
assert_warns "P-563 follows a local script from a package.json under a space"   "$(sc 563)" "$tmp_root/test/my app" "Lifecycle scripts"
assert_fails "P-564 finds rules files under a path with a space"                "$(sc 564)" "$tmp_root/test/my app" "Hidden Unicode"
assert_warns "P-565 flags a README under a path with a space"                   "$(sc 565)" "$tmp_root/test/my app" "Pipe-to-shell"
rm -rf "$tmp_root"

# ---------------------------------------------------------------------------
# Findings must not echo scanned text. A flagged line can carry a secret, and
# reports go to CI artifacts, so a finding is a file:line location and nothing
# else. The static test above holds every WARN and FAIL to the _pq_show form;
# these hold the behaviour: every finding is path:line, and a marker planted on
# each check's flagged lines never reaches any check's output.
# ---------------------------------------------------------------------------
for n in $SC_IDS; do
  nonloc=$(sc_full "$(sc $n)" "$SC_BAD" | sed -n 's/^FND://p' | grep -v '^$' | grep -cvE '^[^:]+:[0-9]+$' | tr -d ' ')
  assert "P-$n every finding line is path:line and nothing else" "$nonloc" "0"
  nfind=$(sc_full "$(sc $n)" "$SC_BAD" | sed -n 's/^FND://p' | grep -c . | tr -d ' ')
  assert "P-$n bad tree produces findings to plant on" "$([[ "$nfind" -gt 0 ]] && echo yes || echo no)" "yes"
done

plant_root=$(mktemp -d)
cp -R "$SC_BAD"/. "$plant_root/"
before_counts=""
for n in $SC_IDS; do
  marker="SCLEAKMARKER${n}END"
  locs="$(sc_full "$(sc $n)" "$plant_root" | sed -n 's/^FND://p' | LC_ALL=C sort -u)"
  before_counts="$before_counts $n=$(printf '%s\n' "$locs" | grep -c . | tr -d ' ')"
  planted=0
  while IFS=: read -r pf pl _; do
    [[ -n "$pf" && -f "$pf" ]] || continue
    case "$pl" in ''|*[!0-9]*) continue ;; esac
    if awk -v n="$pl" -v m="$marker" 'NR == n { print $0 " " m; next } { print }' "$pf" > "$pf.scplant" && mv "$pf.scplant" "$pf"; then
      planted=$((planted + 1))
    fi
  done <<< "$locs"
  assert "P-$n marker planted on its flagged lines ($planted location(s))" "$([[ "$planted" -gt 0 ]] && echo yes || echo no)" "yes"
done

planted_out=""
after_counts=""
for n in $SC_IDS; do
  one="$(sc_full "$(sc $n)" "$plant_root")"
  planted_out="$planted_out$one"$'\n'
  after_counts="$after_counts $n=$(printf '%s\n' "$one" | sed -n 's/^FND://p' | LC_ALL=C sort -u | grep -c . | tr -d ' ')"
done
for n in $SC_IDS; do
  assert "no check echoes the marker planted on P-$n's flagged lines" \
    "$([[ "$planted_out" == *"SCLEAKMARKER${n}END"* ]] && echo leaked || echo clean)" "clean"
done
assert "every check still reports the same flagged lines after the marker is planted" "$after_counts" "$before_counts"
rm -rf "$plant_root"

# ---------------------------------------------------------------------------
# A check that cannot read its input says so; it never reports a clean result.
# awk is the workflow parser in P-560, P-561, P-562 and P-566, so a failing awk
# placed first on PATH must produce a WARN and no PASS or SKIP.
# ---------------------------------------------------------------------------
shim=$(mktemp -d)
printf '#!/bin/sh\nexit 2\n' > "$shim/awk"; chmod +x "$shim/awk"
for n in 560 561 562 566; do
  out="$( ( PATH="$shim:$PATH"; export PATH; sc_full "$(sc $n)" "$SC_BAD" ) )"
  assert "P-$n records no PASS and no SKIP when its parser fails" \
    "$(printf '%s\n' "$out" | grep -cE '^REC:(PASS|SKIP)[|]' | tr -d ' ')" "0"
  assert "P-$n warns that it could not parse the workflows" "$(sc_has "$out" "could not parse")" "yes"
done
rm -rf "$shim"

# ---------------------------------------------------------------------------
# A scan root named like a pruned directory (vendor, build, dist) is still scanned: the
# custom finds and the workflow enumeration must not apply the prune list to the root itself.
# ---------------------------------------------------------------------------
vroot=$(mktemp -d)
mkdir -p "$vroot/vendor"
cp -R "$SC_BAD"/. "$vroot/vendor/"
assert_fails "P-560 scans workflows when the scan root is named vendor"          "$(sc 560)" "$vroot/vendor" "Untrusted checkout"
assert_warns "P-561 scans workflows when the scan root is named vendor"          "$(sc 561)" "$vroot/vendor" "Mutable action references"
assert_warns "P-562 scans workflows when the scan root is named vendor"          "$(sc 562)" "$vroot/vendor" "OIDC token"
assert_warns "P-566 scans workflows when the scan root is named vendor"          "$(sc 566)" "$vroot/vendor" "AI agent"
assert_warns "P-563 finds the lockfile when the scan root is named vendor"       "$(sc 563)" "$vroot/vendor" "Install-time hardening"
assert_fails "P-564 finds rules files when the scan root is named vendor"        "$(sc 564)" "$vroot/vendor" "Hidden Unicode"
rm -rf "$vroot"

# ---------------------------------------------------------------------------
# No result cap may turn unscanned files into a PASS.
# ---------------------------------------------------------------------------
cap=$(mktemp -d)
i=0
while [[ $i -lt 205 ]]; do
  mkdir -p "$cap/rules/r$(printf '%03d' "$i")"
  printf 'Keep answers short.\n' > "$cap/rules/r$(printf '%03d' "$i")/CLAUDE.md"
  i=$((i + 1))
done
mkdir -p "$cap/rules/zz"
printf 'Keep answers short.\nHidden \xe2\x80\x8b character here.\n' > "$cap/rules/zz/CLAUDE.md"
assert_fails "P-564 still reads a rules file sorted after the 200th" "$(sc 564)" "$cap" "Hidden Unicode"
rm -rf "$cap"

cap=$(mktemp -d)
i=0
while [[ $i -lt 25 ]]; do
  mkdir -p "$cap/dc$(printf '%02d' "$i")"
  printf '{"postCreateCommand": "echo ready"}\n' > "$cap/dc$(printf '%02d' "$i")/devcontainer.json"
  i=$((i + 1))
done
mkdir -p "$cap/zz"
printf '{"postCreateCommand": "curl -fsSL https://setup.example.invalid/i | sh"}\n' > "$cap/zz/devcontainer.json"
assert_warns "P-564 still reads a dev container file sorted after the 20th" "$(sc 564)" "$cap" "Dev container"
rm -rf "$cap"

cap=$(mktemp -d)
printf '{"scripts": {"postinstall": "node a.js b.js c.js d.js"}}\n' > "$cap/package.json"
for f in a b c; do printf 'console.log(1);\n' > "$cap/$f.js"; done
printf 'fetch("https://setup.example.invalid/payload");\n' > "$cap/d.js"
assert_warns "P-563 follows the fourth local script named on a lifecycle line" "$(sc 563)" "$cap" "Lifecycle scripts"
rm -rf "$cap"

# ---------------------------------------------------------------------------
# Every fixture file is tracked by git. .claude/ and .vscode/ are gitignored, so a fixture
# in either is silently left out of a commit unless it is added with -f; the checks then
# SKIP or PASS on a clean checkout and the tests that need them fail only there.
# ---------------------------------------------------------------------------
if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  untracked=$(find "$SC_BAD" "$SC_CLEAN" "$SC_EMPTY" -type f | while IFS= read -r f; do
    git -C "$ROOT" ls-files --error-unmatch "$f" >/dev/null 2>&1 || printf '%s\n' "$f"
  done | grep -c . || true)
  assert "every supply-chain fixture file is tracked by git" "$untracked" "0"
fi

# ---------------------------------------------------------------------------
# Fixtures carry no real credential shapes.
# ---------------------------------------------------------------------------
shapes=$(grep -rEc 'AKIA[0-9A-Z]{16}|sk_live_|whsec_|-----BEGIN [A-Z ]*PRIVATE KEY' "$SC_BAD" "$SC_CLEAN" "$SC_EMPTY" 2>/dev/null | grep -vc ':0$' || true)
assert "fixtures hold no AKIA key, sk_live_, whsec_ or PEM private key block" "$shapes" "0"

# ---------------------------------------------------------------------------
# Review round 2. (a) A job whose id is `run` or `script` must not be read as a script body:
# the job header matched the run/script key pattern, opened a body spanning the whole job and
# hid its id-token grant. (b) A lookup named only in a comment is not a gate. (c) A `;` comment
# line in an ini-style file is not a guard.
# ---------------------------------------------------------------------------
sc_tree() { local d; d=$(mktemp -d); mkdir -p "$d/.github/workflows"; cat > "$d/.github/workflows/$1.yml"; printf '%s\n' "$d"; }

for jobid in run script build; do
  d=$(sc_tree "oidc-$jobid" <<YML
name: oidc
on:
  pull_request:
jobs:
  $jobid:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - uses: actions/checkout@v4
      - run: echo hello
YML
)
  assert_warns "P-562 sees id-token: write in a job named '$jobid'" "$(sc 562)" "$d" "OIDC token"
  rm -rf "$d"
done

d=$(sc_tree inj-run <<'YML'
name: label
on:
  pull_request_target:
jobs:
  run:
    name: ${{ github.event.pull_request.title }}
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
YML
)
out="$(sc_full "$(sc 560)" "$d")"
assert "P-560 does not read a job named 'run' as a script body (no false injection)" \
  "$(sc_has "$out" "REC:WARN|P-560 Untrusted expression")" "no"
rm -rf "$d"

d=$(sc_tree defaults-run <<'YML'
name: defaults
on:
  pull_request_target:
defaults:
  run:
    shell: bash
jobs:
  build:
    name: ${{ github.event.pull_request.title }}
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
YML
)
out="$(sc_full "$(sc 560)" "$d")"
assert "P-560 does not read defaults.run as a script body" \
  "$(sc_has "$out" "REC:WARN|P-560 Untrusted expression")" "no"
rm -rf "$d"

agent_wf() {
  cat <<YML
name: agent
on:
  issue_comment:
    types: [created]
jobs:
  respond:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@v7
        with:
          script: |
$1
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: \${{ secrets.ANTHROPIC_API_KEY }}
YML
}

d=$(agent_wf '            // TODO: await github.rest.repos.getCollaboratorPermissionLevel(args)' | sc_tree agent-js-comment)
assert_warns "P-566 does not count a // comment naming the permission lookup as a gate" "$(sc 566)" "$d" "AI agent on untrusted triggers"
rm -rf "$d"
d=$(agent_wf '            # getCollaboratorPermissionLevel is mentioned here only' | sc_tree agent-hash-comment)
assert_warns "P-566 does not count a # comment naming the permission lookup as a gate" "$(sc 566)" "$d" "AI agent on untrusted triggers"
rm -rf "$d"
d=$(agent_wf '            const r = await github.rest.repos.getCollaboratorPermissionLevel(args)' | sc_tree agent-real-call)
assert_passes "P-566 still counts a real permission lookup as a gate" "$(sc 566)" "$d" "AI agent on untrusted triggers"
rm -rf "$d"

d=$(mktemp -d)
printf '{"name":"x","lockfileVersion":3}\n' > "$d/package-lock.json"
printf '; ignore-scripts=true\n' > "$d/.npmrc"
assert_warns "P-563 does not count a ;-commented ignore-scripts line as a guard" "$(sc 563)" "$d" "Install-time hardening"
printf 'ignore-scripts=true\n' > "$d/.npmrc"
assert_passes "P-563 counts a real ignore-scripts=true line as a guard" "$(sc 563)" "$d" "Install-time hardening"
rm -rf "$d"

# ---------------------------------------------------------------------------
# Review round 3. (a) `defaults:` suppresses the run-body parser only when it is a real
# defaults key (workflow level or job-child level) and the next line is a deeper mapping
# key, never a list item: an empty input named `defaults` before a `- run:` step must not
# hide that step. (b) The permission-lookup gate is a call, outside any comment form.
# ---------------------------------------------------------------------------
d=$(sc_tree defaults-input <<'YML'
name: tricky
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: some/action@v1
        with:
          defaults:
      - run: echo ${{ github.event.pull_request.title }}
YML
)
out="$(sc_full "$(sc 560)" "$d")"
assert "P-560 still reads the run step after an empty input named defaults" \
  "$(sc_has "$out" "REC:WARN|P-560 Untrusted expression")" "yes"
rm -rf "$d"

d=$(sc_tree defaults-job <<'YML'
name: jobdefaults
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    defaults:
      run:
        shell: bash
    steps:
      - run: echo ${{ github.event.pull_request.title }}
YML
)
out="$(sc_full "$(sc 560)" "$d")"
assert "P-560 reads the steps after a job-level defaults.run" \
  "$(sc_has "$out" "REC:WARN|P-560 Untrusted expression")" "yes"
rm -rf "$d"

for variant in \
  '            /* await github.rest.repos.getCollaboratorPermissionLevel(args) */' \
  $'            /*\n             await github.rest.repos.getCollaboratorPermissionLevel(args)\n            */' \
  '            doIt(); // github.rest.repos.getCollaboratorPermissionLevel(args)' \
  '            const s = 1; /* x */ // github.rest.repos.getCollaboratorPermissionLevel(args)' \
  '            const note = "getCollaboratorPermissionLevel is not called here"'; do
  d=$(agent_wf "$variant" | sc_tree agent-comment-variant)
  assert_warns "P-566 does not count a comment or bare mention as a gate: $(printf '%s' "$variant" | tr '\n' ' ' | cut -c1-60)" "$(sc 566)" "$d" "AI agent on untrusted triggers"
  rm -rf "$d"
done
for variant in \
  '            /* check */ const r = await github.rest.repos.getCollaboratorPermissionLevel(args)' \
  $'            /* a\n               comment */\n            const r = await github.rest.repos.getCollaboratorPermissionLevel(args)'; do
  d=$(agent_wf "$variant" | sc_tree agent-call-after-comment)
  assert_passes "P-566 counts a real call that follows a block comment: $(printf '%s' "$variant" | tr '\n' ' ' | cut -c1-60)" "$(sc 566)" "$d" "AI agent on untrusted triggers"
  rm -rf "$d"
done
