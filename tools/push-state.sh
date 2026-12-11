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
#   PUSH_ATTEMPTS    attempts before giving up (default 5)
#   PUSH_SLEEP_BASE  seconds multiplied by the attempt number between failed rebases (default 3)
###############################################################################
set -uo pipefail

BRANCH="${1:-master}"
ATTEMPTS="${PUSH_ATTEMPTS:-5}"
SLEEP_BASE="${PUSH_SLEEP_BASE:-3}"

attempt=1
while [[ "$attempt" -le "$ATTEMPTS" ]]; do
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
