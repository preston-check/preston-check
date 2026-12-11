#!/bin/bash
###############################################################################
# tools/push-state.sh [branch] — push HEAD to origin/<branch> for a workflow that writes state to the repository,
# rebasing over pushes that landed meanwhile, and failing loudly when it cannot.
#
# Four workflows ended with `git push origin HEAD:master || true`. When two runs overlap the second push is
# rejected as non-fast-forward and `|| true` hides it: the run is green and its state is gone. That happened on
# 2026-12-11 when two ingests were dispatched together; one reported success and its queue and per-feed health
# never reached master.
#
# On a rejected push the commit is replayed onto the new tip with `-X theirs`. In a rebase "theirs" is the commit
# being replayed, that is this run's own: per-source state files belong to the run that wrote them, and the
# derived file both runs rewrite (correlated.json) is regenerated from the queue, so this run's version wins.
#
# It is also not a way to put unreviewed code on the branch. Workflows can be dispatched from any ref, and replaying a
# feature branch's commits with `-X theirs` would succeed where a plain push is rejected. So it refuses unless (1) when
# it runs in GitHub Actions the ref is the target branch, (2) exactly one commit is ahead of origin/<branch> (the run's
# own state commit, not a branch), and (3) every path that commit changes matches a pattern the calling workflow
# declares. The checks run before every attempt, including after a rebase.
#
#   usage: tools/push-state.sh <branch> <path-pattern>...      (patterns are shell globs, quoted by the caller)
#   PUSH_ATTEMPTS    attempts before giving up (default 5)
#   PUSH_SLEEP_BASE  seconds multiplied by the attempt number between failed rebases (default 3)
###############################################################################
set -uo pipefail

BRANCH="${1:-master}"
shift || true
PATTERNS=("$@")
ATTEMPTS="${PUSH_ATTEMPTS:-5}"
SLEEP_BASE="${PUSH_SLEEP_BASE:-3}"

refuse() { echo "::error::push-state refused: $1" >&2; exit 1; }

[[ "${#PATTERNS[@]}" -gt 0 ]] || refuse "no path patterns declared; usage: push-state.sh <branch> <path-pattern>..."
if [[ -n "${GITHUB_ACTIONS:-}" && "${GITHUB_REF:-}" != "refs/heads/$BRANCH" ]]; then
  refuse "running on ${GITHUB_REF:-an unknown ref}, not refs/heads/$BRANCH; a state push from another ref would carry that ref's commits"
fi

# Run before every attempt: the state commit is the only thing ahead of the branch, and it touches only declared paths.
guard() {
  git fetch -q origin "$BRANCH" 2>/dev/null || return 0   # nothing to compare against yet; the push itself will say
  local ahead path ok pat
  ahead="$(git rev-list --count "origin/$BRANCH..HEAD")"
  [[ "$ahead" -eq 1 ]] || refuse "$ahead commits are ahead of origin/$BRANCH; a state push carries exactly one"
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    ok=0
    for pat in "${PATTERNS[@]}"; do
      # shellcheck disable=SC2254  # the pattern is a glob on purpose
      case "$path" in $pat) ok=1; break ;; esac
    done
    [[ "$ok" -eq 1 ]] || refuse "the commit changes $path, which matches none of the declared patterns"
  done < <(git diff-tree --no-commit-id --name-only -r HEAD)
}

attempt=1
while [[ "$attempt" -le "$ATTEMPTS" ]]; do
  guard
  if git push origin "HEAD:$BRANCH"; then
    exit 0
  fi
  echo "push rejected (attempt $attempt of $ATTEMPTS): rebasing onto origin/$BRANCH" >&2
  if ! git pull --rebase -X theirs origin "$BRANCH"; then
    git rebase --abort 2>/dev/null || true
    sleep $((attempt * SLEEP_BASE))
  fi
  attempt=$((attempt + 1))
done

echo "::error::could not push HEAD to $BRANCH after $ATTEMPTS attempts: the state it holds is NOT saved" >&2
exit 1
