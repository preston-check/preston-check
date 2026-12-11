# shellcheck shell=bash
###############################################################################
# tests/lib/test_push_state.sh — tools/push-state.sh, the push that state-writing workflows use.
#
# Four workflows ended with `git push origin HEAD:master || true`. When two runs overlap, the second push is
# rejected as non-fast-forward and the `|| true` hides it: the run is green and its state (the ingest queue, the
# per-source health, the drift report) is gone. It happened on 2026-12-11 when two ingests were dispatched
# together: one reported success and its state never reached master. These tests use a real bare remote and two
# real clones, so they reproduce the race instead of describing it.
###############################################################################

echo "--- push-state.sh tests ---"

PS_SCRIPT="$ROOT/tools/push-state.sh"
# This file runs inside GitHub Actions in CI, where GITHUB_ACTIONS and GITHUB_REF are set (refs/pull/N/merge) and the ref
# guard would correctly refuse every case below. Cases that are not about the ref guard run with both unset.

ps_repo() { # builds a bare remote and returns its path; seeds master with one commit
  local bare seed; bare="$(mktemp -d)"; seed="$(mktemp -d)"
  git init -q --bare -b master "$bare"
  git -C "$seed" init -q -b master
  git -C "$seed" config user.email t@example.test; git -C "$seed" config user.name t
  mkdir -p "$seed/state"; echo seed > "$seed/state/base.json"; echo '{"n":0}' > "$seed/correlated.json"
  git -C "$seed" add -A; git -C "$seed" commit -q -m seed; git -C "$seed" push -q "$bare" master
  rm -rf "$seed"; printf '%s\n' "$bare"
}
ps_clone() { local d; d="$(mktemp -d)"; git clone -q "$1" "$d" 2>/dev/null; git -C "$d" config user.email t@example.test; git -C "$d" config user.name t; printf '%s\n' "$d"; }
ps_commit() { # <clone> <file> <content>
  mkdir -p "$(dirname "$1/$2")"; printf '%s\n' "$3" > "$1/$2"; git -C "$1" add -A; git -C "$1" commit -q -m "state $2"
}

# An uncontended push goes through.
bare="$(ps_repo)"; a="$(ps_clone "$bare")"
ps_commit "$a" state/a.json '{"a":1}'
( cd "$a" && PUSH_SLEEP_BASE=0 env -u GITHUB_ACTIONS -u GITHUB_REF bash "$PS_SCRIPT" master 'state/*' correlated.json >/dev/null 2>&1 ); rc=$?
assert "push-state: an uncontended push succeeds" "$rc" "0"
assert "push-state: and the commit is on the remote" "$(git -C "$bare" log --format=%s master | head -1)" "state state/a.json"
rm -rf "$a" "$bare"

# The race: A and B both start from the same master; A pushes first; B's plain push would be rejected.
bare="$(ps_repo)"; a="$(ps_clone "$bare")"; b="$(ps_clone "$bare")"
# A run makes ONE commit holding its per-source state and the derived file it rewrote.
ps_commit2() { # <clone> <file1> <content1> <file2> <content2>
  mkdir -p "$(dirname "$1/$2")"; printf '%s\n' "$3" > "$1/$2"; printf '%s\n' "$5" > "$1/$4"
  git -C "$1" add -A; git -C "$1" commit -q -m "state $2"
}
ps_commit2 "$a" state/a.json '{"a":1}' correlated.json '{"n":"from-a"}'
ps_commit2 "$b" state/b.json '{"b":1}' correlated.json '{"n":"from-b"}'
( cd "$a" && PUSH_SLEEP_BASE=0 env -u GITHUB_ACTIONS -u GITHUB_REF bash "$PS_SCRIPT" master 'state/*' correlated.json >/dev/null 2>&1 )
assert "push-state: the old form loses the second run's state (reproduction)" \
  "$( cd "$b" && git push origin HEAD:master >/dev/null 2>&1 || true; git -C "$bare" log --format=%s master | grep -c 'state state/b.json' | tr -d ' ')" "0"
( cd "$b" && PUSH_SLEEP_BASE=0 env -u GITHUB_ACTIONS -u GITHUB_REF bash "$PS_SCRIPT" master 'state/*' correlated.json >/dev/null 2>&1 ); rc=$?
assert "push-state: the rejected second push is rebased and succeeds" "$rc" "0"
assert "push-state: both runs' state files reach the remote" \
  "$(git -C "$bare" show master:state/a.json >/dev/null 2>&1 && git -C "$bare" show master:state/b.json >/dev/null 2>&1 && echo both || echo missing)" "both"
assert "push-state: a derived file both runs wrote takes the pushing run's content, not a conflict" \
  "$(git -C "$bare" show master:correlated.json | tr -d '\n')" '{"n":"from-b"}'
rm -rf "$a" "$b" "$bare"

# A push that can never succeed fails loudly: a green run with no saved state is the defect.
bare="$(ps_repo)"; a="$(ps_clone "$bare")"
mkdir -p "$bare/hooks"; printf '#!/bin/sh\necho rejected by policy >&2\nexit 1\n' > "$bare/hooks/pre-receive"; chmod +x "$bare/hooks/pre-receive"
ps_commit "$a" state/a.json '{"a":1}'
out="$( cd "$a" && PUSH_ATTEMPTS=2 PUSH_SLEEP_BASE=0 env -u GITHUB_ACTIONS -u GITHUB_REF bash "$PS_SCRIPT" master 'state/*' correlated.json 2>&1 )"; rc=$?
assert "push-state: a push that cannot succeed exits non-zero" "$([[ $rc -ne 0 ]] && echo yes || echo no)" "yes"
assert "push-state: and says the state is not saved" "$(printf '%s\n' "$out" | grep -c 'NOT saved' | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes"
rm -rf "$a" "$bare"

# The script must not become a way to put unreviewed code on master. Workflows can be dispatched from any ref, and
# replaying a feature branch's commits onto master with `-X theirs` would succeed where a plain push is rejected.
bare="$(ps_repo)"; a="$(ps_clone "$bare")"
ps_commit "$a" state/a.json '{"a":1}'
out="$( cd "$a" && GITHUB_ACTIONS=true GITHUB_REF=refs/heads/feature/x PUSH_SLEEP_BASE=0 bash "$PS_SCRIPT" master 'state/*' 2>&1 )"; rc=$?
assert "push-state: refuses to run on a ref other than the target branch" "$([[ $rc -ne 0 ]] && echo yes || echo no)" "yes"
assert "push-state: ... and nothing was pushed" "$(git -C "$bare" log --format=%s master | grep -c 'state state/a.json' | tr -d ' ')" "0"
( cd "$a" && GITHUB_ACTIONS=true GITHUB_REF=refs/heads/master PUSH_SLEEP_BASE=0 bash "$PS_SCRIPT" master 'state/*' >/dev/null 2>&1 ); rc=$?
assert "push-state: runs on the target branch" "$rc" "0"
rm -rf "$a" "$bare"

bare="$(ps_repo)"; a="$(ps_clone "$bare")"
ps_commit "$a" state/a.json '{"a":1}'; ps_commit "$a" .github/workflows/evil.yml 'name: x'
( cd "$a" && PUSH_SLEEP_BASE=0 env -u GITHUB_ACTIONS -u GITHUB_REF bash "$PS_SCRIPT" master 'state/*' >/dev/null 2>&1 ); rc=$?
assert "push-state: refuses when more than one commit is ahead (a branch, not a state commit)" "$([[ $rc -ne 0 ]] && echo yes || echo no)" "yes"
assert "push-state: ... and nothing was pushed" "$(git -C "$bare" log --format=%s master | wc -l | tr -d ' ')" "1"
rm -rf "$a" "$bare"

bare="$(ps_repo)"; a="$(ps_clone "$bare")"
mkdir -p "$a/state" "$a/.github/workflows"; echo '{"a":1}' > "$a/state/a.json"; echo 'name: x' > "$a/.github/workflows/evil.yml"
git -C "$a" add -A; git -C "$a" commit -q -m "state plus a workflow"
out="$( cd "$a" && PUSH_SLEEP_BASE=0 env -u GITHUB_ACTIONS -u GITHUB_REF bash "$PS_SCRIPT" master 'state/*' 2>&1 )"; rc=$?
assert "push-state: refuses a commit that touches a path outside the declared patterns" "$([[ $rc -ne 0 ]] && echo yes || echo no)" "yes"
assert "push-state: ... and names the path" "$(printf '%s\n' "$out" | grep -c 'evil.yml' | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes"
rm -rf "$a" "$bare"

bare="$(ps_repo)"; a="$(ps_clone "$bare")"
ps_commit "$a" state/a.json '{"a":1}'
( cd "$a" && PUSH_SLEEP_BASE=0 env -u GITHUB_ACTIONS -u GITHUB_REF bash "$PS_SCRIPT" master >/dev/null 2>&1 ); rc=$?
assert "push-state: refuses to run with no declared path patterns" "$([[ $rc -ne 0 ]] && echo yes || echo no)" "yes"
rm -rf "$a" "$bare"

# After a rebase the replayed commit is checked again against the same rules.
bare="$(ps_repo)"; a="$(ps_clone "$bare")"; b="$(ps_clone "$bare")"
ps_commit "$a" state/a.json '{"a":1}'
ps_commit "$b" state/b.json '{"b":1}'
( cd "$a" && PUSH_SLEEP_BASE=0 env -u GITHUB_ACTIONS -u GITHUB_REF bash "$PS_SCRIPT" master 'state/*' >/dev/null 2>&1 )
( cd "$b" && PUSH_SLEEP_BASE=0 env -u GITHUB_ACTIONS -u GITHUB_REF bash "$PS_SCRIPT" master 'state/*' >/dev/null 2>&1 ); rc=$?
assert "push-state: the guarded race still resolves" "$rc" "0"
rm -rf "$a" "$b" "$bare"

# The workflows use it; none swallows a push.
swallowed="$(grep -nE 'git push[^#]*\|\| *(true|:)' "$ROOT"/.github/workflows/*.yml 2>/dev/null || true)"
assert "push-state: no workflow swallows a failed push with || true" "${swallowed:-none}" "none"
for w in threat-intel-ingest drift-detection dual-use-audit telemetry-aggregate; do
  assert "push-state: $w pushes through push-state.sh" "$(grep -c 'tools/push-state.sh' "$ROOT/.github/workflows/$w.yml" | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes"
done
for w in threat-intel-ingest drift-detection dual-use-audit telemetry-aggregate; do
  line="$(grep 'tools/push-state.sh' "$ROOT/.github/workflows/$w.yml" | head -1)"
  assert "push-state: $w declares the paths it may push" "$(printf '%s' "$line" | awk '{print (NF >= 4) ? "yes" : "no"}')" "yes"
done
