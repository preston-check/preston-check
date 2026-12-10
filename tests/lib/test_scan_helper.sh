# shellcheck shell=bash
###############################################################################
# tests/lib/test_scan_helper.sh — The shared file-listing helper (_pq_files) that
# every incident-family check embeds.
#
# Two defects lived in it, both silent. (1) Several greps run in parallel and share
# one pipe: on Linux a write larger than PIPE_BUF (4096 bytes) is not atomic, so a
# batch of long paths could be spliced with another batch, producing corrupt names,
# duplicates and lost files. It reproduced on Debian and Ubuntu (GNU grep) and not on
# macOS, which is why the first signal was a CI-only failure. (2) `find "$SRC"` with a
# prune list tests the start point too, so a scan root named vendor, build or dist was
# pruned whole and the check saw no files.
###############################################################################

echo "--- Shared scan helper tests ---"

SH_CHECKS="$ROOT/checks"

# --- static: every copy of the helper carries both fixes --------------------------
sh_files=$(grep -l '^_pq_files() {' "$SH_CHECKS"/*.sh 2>/dev/null || true)
sh_total=$(printf '%s\n' "$sh_files" | grep -c . || true)
assert "the helper is embedded in the incident-family checks" "$([[ "$sh_total" -ge 42 ]] && echo yes || echo "no: $sh_total")" "yes"
sh_unbuffered=$(printf '%s\n' "$sh_files" | while IFS= read -r f; do
  [[ -z "$f" ]] && continue
  grep -q 'grep -lIE --line-buffered' "$f" || echo "$f"
done)
assert "every copy of _pq_files runs its parallel greps line-buffered" "${sh_unbuffered:-none}" "none"
sh_unrooted=$(grep -nE 'find "\$SRC" ("\$\{[a-z_]*prune\[@\]\}"|\\\( -name node_modules)' "$SH_CHECKS"/*.sh 2>/dev/null || true)
assert "no find over the scan root carries a prune list without -mindepth 1" "${sh_unrooted:-none}" "none"

# --- dynamic: parallel output is never spliced -------------------------------------
# 1,200 files with long names, listed repeatedly. Any corrupt or lost name fails it.
sh_big=$(mktemp -d)
mkdir -p "$sh_big/d"
sh_pad="$(printf '%0200d' 0)"
sh_i=0
while [[ $sh_i -lt 1200 ]]; do
  printf 'x\n' > "$sh_big/d/f-$sh_i-$sh_pad.tf"
  sh_i=$((sh_i + 1))
done
sh_helper="$(sed -n '/pqc-common:begin/,/pqc-common:end/p' "$SH_CHECKS"/361-*.sh)"
sh_bad=0
sh_run=0
while [[ $sh_run -lt 12 ]]; do
  sh_list="$(SOURCE_DIR="$sh_big" bash --noprofile --norc -c "$sh_helper"$'\n'"_pq_files '.' --include='*.tf'" 2>/dev/null)"
  sh_n=$(printf '%s\n' "$sh_list" | grep -c . || true)
  sh_ok=$(printf '%s\n' "$sh_list" | grep -cE "^$sh_big/d/f-[0-9]+-0{200}\.tf\$" || true)
  sh_uniq=$(printf '%s\n' "$sh_list" | sort -u | grep -c . || true)
  [[ "$sh_n" -eq 1200 && "$sh_ok" -eq 1200 && "$sh_uniq" -eq 1200 ]] || sh_bad=$((sh_bad + 1))
  sh_run=$((sh_run + 1))
done
assert "_pq_files lists every long-named file exactly once in each of 12 parallel runs" "$sh_bad" "0"
rm -rf "$sh_big"

# --- dynamic: a scan root named like a pruned directory is still scanned -------------
# One representative of each helper family, plus the two checks with their own prune find.
sh_pair() {   # sh_pair <check id> <fixture dir name>
  local check fixture normal under_vendor d
  check="$(ls "$SH_CHECKS"/"$1"-*.sh | head -1)"; fixture="$ROOT/testdata/$2"
  normal="$(run_check_output "$check" "$fixture" | grep '^RESULT:' | sort)"
  d=$(mktemp -d); mkdir -p "$d/vendor"; cp -R "$fixture"/. "$d/vendor/"
  under_vendor="$(run_check_output "$check" "$d/vendor" | grep '^RESULT:' | sort)"
  rm -rf "$d"
  if [[ -n "$(printf '%s\n' "$normal" | grep -E '^RESULT:(WARN|FAIL):')" ]]; then
    assert "P-$1 under a scan root named vendor gives the same results as under any other name" "$under_vendor" "$normal"
  else
    FAIL=$((FAIL+1)); FAIL_NAMES+=("P-$1 reference run on $2 found nothing: the comparison would be vacuous"); echo "  FAIL: P-$1 reference run on $2 found nothing"
  fi
}
sh_pair 361 pqc-bad
sh_pair 377 pqc-bad
sh_pair 379 cust-bad
sh_pair 390 cust-bad
sh_pair 391 defi-bad
sh_pair 560 sc-bad
sh_pair 580 fin-bad
sh_pair 581 fin-bad
