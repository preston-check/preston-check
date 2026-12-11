# Changelog

All notable changes to Preston-Check are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased] — 2026-12-10 — Incident-driven checks, post-quantum readiness, and a pipeline review

### Added — Thirty-three incident-driven checks (tag `incident-2026`)

Written from the 2026 breaches, each citing the incident in its `origin` metadata, labelled as reported
and not independently reproduced. Custody signing chain, P-379..P-390 and P-395 (thirteen; nine also tagged
`binance-2026`): EIP-7702 delegation policy and revocation readiness, raw-sign surfaces, signing decisions
that trust caller-asserted fields, blast radius, deploy paths and AI agents that reach signing
environments, pre-signed and durable-nonce transactions, weak entropy, MPC retried after an abort,
co-located quorum keys, developer-endpoint isolation. Bridges and lending forks, P-391..P-394: verifier
quorum, mint-amount trust, ambiguous message construction, lending-fork valuation. CI and supply chain,
P-560..P-566: poisoned pipeline execution, mutable action references and secret exposure, publish
pipelines, install-time code execution, agent and IDE configuration, unverified installers, AI agents in
CI. Fintech, cloud and API, P-580..P-588: cross-account trust, keys beside ciphertext, webhook
verification that fails open, payment-page scripts and CSP, non-production bridged to production, static
payment credentials, OAuth token hygiene, phishing-resistant MFA, payment data in logs. Run with
`preston-check --tag incident-2026`. Findings are `file:line` only; vocabulary-based checks report WARN.
Incident narrative, incident-to-check matrix and what no source scan can see: `docs/incident-coverage.md`.

### Added — Seven host, network and edge checks from the Security Rings Cookbook (tag `security-rings`)

P-600 SSH daemon, P-601 kernel parameters, P-602 systemd service sandbox, P-603 container privilege, P-604 firewall default
policy, P-605 forwarded-header trust and origin bypass, P-606 metadata service and unrestricted egress. They apply the
consumer's own precedence (sshd's first-value-wins and Match blocks, sysctl's later assignment and glob rules, systemd's
last scalar) and judge only what a file states: a missing key is not reported, and a file a line scanner cannot read is
reported as not judged, never as a pass. Each was run against the real consumer where one is available (`sshd -T`,
systemd-sysctl, procps sysctl, `nft -c`, `docker compose config`). `docs/security-rings-coverage.md` records what each
check judges and reports as not judged, the review history, and what no source scan can verify. Run with
`preston-check --tag security-rings`.

### Changed — P-383 recognises a caller-declared device class

A signing policy whose approvals are plain records with a self-declared device class, and the request accessors frameworks
put between the request and the field (`req.json.get("risk_score")`, `request.POST.get("kyc_passed")`), were missed. Both
are reported now; a device class looked up in an enrolment directory is not.

The catalog is now 1,398 checks (342 main, 20 deep, 1,036 promoted).

### Fixed — Records from structured incident sources were dropped by the correlator

A record with no CVE id could never be corroborated by a second source, so a proactive record was always dropped: all of
DeFiLlama's incidents (107 queued by the first run) would have gone nowhere. A source can now mark a labelled, curated record
`standalone`: it passes the two-source rule alone and is written with `proactive_only` and `standalone_only` set; at most 25 per
run are written to `correlated.json`, strongest first.

### Fixed — Standalone records could borrow another record's provenance, and held records were synthesized every run

Orchestrate matched a candidate to its correlated record by testing whether an id appeared inside the candidate's filename, so a
standalone candidate could take another record's authoritative sources and ship as verified (and CVE-2024-12345's files matched
CVE-2024-1234). Synthesize now writes the record beside each candidate, orchestrate reads exactly that file, a candidate with no
readable sidecar is held as uncorroborated, and a `standalone_only` or `proactive_only` record is never corroborated. Synthesis
only skipped ids in the accepted tier, so a record held in the proposed tier was synthesized again every run (65 checks for one
CVE had accumulated): it now skips ids held in either tier, reads them from the rendered header, serves corroborated records
first and gives standalone records one slot in five. The CVE id pattern has one definition (case-insensitive, upper-cased,
bounded) shared by ingest and the correlator.

Review of that fix found three defects in it, also fixed. A record held in the proposed tier is now synthesized again once an
authoritative source corroborates it (skipping it would have kept it unverified forever and let a proactive post pre-seed an
id); the synthesis quota applies to every record resting on one proactive signal, not only the `standalone_only` flag; and the
check header is written and read with one idea of a line (no Unicode line separator or control character survives rendering, so
a title can no longer forge a `description:` line), guarded by a test over every committed header. "Corroborated" now has a
single definition, `tools/corroboration.py`, shared by synthesize and orchestrate.

### Fixed — Ingest state could silently fail to reach master; a new feed flooded the queue

Four workflows ended with `git push origin HEAD:master || true`; when two runs overlapped, the second push was rejected and its
state (queue, per-feed health, drift report) was lost with a green run. They now push through `tools/push-state.sh` (rebases over
concurrent pushes, fails loudly), guarded by `inv.state-push-not-swallowed`. A newly listed feed queues its newest ten items and marks
its back catalogue seen (the first run had queued 2,203 candidates).

### Fixed — One lint-failing generated check discarded a whole orchestrate run

The workflow's lint step ran after orchestrate had promoted the run's checks, so one model-written check with an unused variable
(SC2034, run 48720280803) failed the run and discarded the good promotions beside it. Strict shellcheck and `tools/lint-check.sh`
now run per candidate inside orchestrate, right after the sandbox gate and before any model spend: that candidate alone is
rejected (`rejected:lint`, retry queue) and the rest continue. The workflow step remains as the backstop.
The run log now prints one line per candidate with its lint verdict and, for a rejection, the reasons (counts alone read the
same with or without the gate).

### Added — More threat-intelligence sources, and per-feed health

The RSS source had 151 feeds, 31 of which (21 percent) produced nothing usable (closed, moved, or an HTML page served with HTTP 200),
and nothing said so. Now each feed's health is recorded in the committed state file, a non-feed response counts as a failed
request, the parser reads RSS 1.0 (RDF) as well as RSS 2.0 and Atom, feeds are fetched concurrently, and the watchdog escalates
when a quarter of the feeds have been dead for two weeks. The list has 181 feeds: 9 dead ones removed, 11 repointed, 39 added
across attack-technique and detection content (ATT&CK, Sigma, Nuclei, Metasploit, Atomic Red Team, LOLBAS), offensive research,
on-chain incident reporting, cloud, software supply chain, AI agents and government advisories. New source `defillama_hacks`:
DeFiLlama's incident database with the technique used, the loss and the chains (first run emits the last 90 days only).
Detail: `docs/pipeline-reliability.md`, addendum 2026-12-11.

### Changed — Post-quantum checks measured against the Post-Quantum Cookbook

`tests/lib/test_pqc_cookbook.sh` (100 assertions) treats the cookbook (written 2026-12-10, examples compiled
and run) as an oracle and found disagreements, now fixed. P-367 no longer reports a post-quantum-only age
recipient (`age1pq1…`) as classical, reports a file addressed to both kinds, and reports a pin of age older
than 1.3.0. P-362 detects what silently turns the hybrid off (Go `GODEBUG=tlsmlkem=0`/`tlssecpmlkem=0`, the
rustls `ring` provider and `kx_groups` lists, OpenSSL `SSL_CTX_set1_groups_list`); P-363 reports a hybrid listed
after a classical group in `KexAlgorithms`, a `-` line that removes the hybrid from the defaults, and `ssh-keygen` key
generation (a `^` line is judged by its first algorithm; a `+` line adds to the defaults and no longer warns; values may be quoted; a failed parse is a WARN, never a pass); P-373 reports a hand-written hybrid
combiner; P-376 flags every column too small for the smallest post-quantum artefact of its kind instead of only
columns of 512 characters or fewer, so a `signature VARCHAR(2048)` column is now reported (new WARNs on existing
trees are expected there). NIST IR 8547 is described as final (2026-10-27), not a draft. What no source scan can
verify is listed in `docs/pqc-coverage.md`.

### Fixed — Shared file-listing helper: spliced output on Linux, pruned scan root

The helper embedded in every incident-family check ran `xargs -P` greps into one pipe; on Linux a write
over PIPE_BUF is not atomic, so batches of long paths were spliced together, silently losing files
(reproduced in a Debian container: 144 corrupt names in 6 of 25 runs; none with `--line-buffered`).
`find` with a prune list also pruned a scan root named `vendor`, `build` or `dist`. Fixed in all 51 copies;
`tests/lib/test_scan_helper.sh` guards both, and `tests/run-tests-linux.sh` runs the suite in a Debian
container so Linux-only behaviour shows up before CI.

### Fixed — Silent ingest failures; unverified installers in our own workflows

`abuse_ch` was dead for 50 days behind "1/1 sources succeeded" (ThreatFox export URL returns 410): HTTP
failures are now counted, a source whose every request failed is a failed source, the state file records
`consecutive_failures` and a scrubbed `last_error`, and the watchdog escalates a dead source. The
`abuse_ch` source uses the keyed API and records `skipped` with a reason until `ABUSECH_AUTH_KEY` exists.
Both actionlint installs now download a release asset and verify a pinned sha256; the gate invariant
`inv.no-download-piped-to-shell` fails any workflow that pipes a download into a shell.

### Added — Post-quantum readiness family (P-361..P-378) and `--pqc`

Eighteen new core checks, alongside the existing P-360 assessment, cover harvest-now-decrypt-later
exposure (classical key exchange and key wrapping, TLS that blocks hybrid ML-KEM, SSH, IPsec and
WireGuard), signatures and long-lived trust (signing, release signing chains, long-lived certificates),
wallet and custody signing lock-in (ecrecover, secp256k1 and Ed25519 wallets, threshold ECDSA, address
reuse, pairing-based zk), post-quantum adoption hygiene (broken and pre-standard algorithms,
hand-written lattice code, derandomised encapsulation, stateful LMS/XMSS state safety) and migration
readiness (hard-coded algorithms, undersized columns and buffers, CBOM and migration plan, KMS/HSM
key specs). `preston-check --pqc` (and `pqc-only: 'true'` on the GitHub Action) runs only this family
and prints an exposure summary by urgency; `--tag NAME` filters on the new `tags` metadata field.
Findings are `file:line` locations only, so a matched line cannot carry a credential into a report.
Design, coverage and remediation order: `docs/pqc-coverage.md`.

### Fixed — Quality gate had been dead since 2026-10-18

`ubuntu-latest` rolled to 26.04, where Playwright cannot install chromium, so the gate failed in
seconds on every run and blocked all deploy workflows and every promotion PR: no release since
v1.8.562, 46 promotion PRs stranded. Pinned the runner; `inv.browser-runner-pinned` guards the class.
The orchestrate cycle now closes superseded promotion PRs (`inv.orchestrate-sweeps-superseded-prs`).

### Fixed — Customer sign-in, install host and alerting

The sign-in page told customers "Code sent" when the auth Worker had failed to send it (SES key dead
since 2026-12-01); it now says so and names support. `get.preston-check.com` never served a valid
certificate; its Worker now has a gated deploy workflow and `inv.every-worker-has-a-deploy-workflow`,
and the GitHub Action installs from the release asset directly. The watchdog probes the public
endpoints, reports the AWS error behind an SES failure, and mirrors its report into a GitHub issue
when e-mail does not get through. Detail: `docs/pipeline-reliability.md`, addendum 2026-12-09.

### Changed — E-mail: Resend first, SES as fallback; the AWS account is gone

The auth Worker and `tools/notify_promotion.py` try every configured provider in order (Resend, then
SES) until one delivers, so a configured-but-dead provider no longer blocks a working one. The watchdog's
sign-in probe uses Resend's test recipient. New gate scenarios cover Resend delivery beside a dead SES,
Resend failing over to SES, and all providers failing (reported as not sent). Operator runbook rewritten
for the post-AWS setup (Resend outbound, Cloudflare Email Routing inbound).

## [1.8.6] — 2026-07-13 — Security & reliability overhaul

The verification wall, self-monitoring, and promotion policy were audited and
hardened end to end. This overhaul rolled out incrementally across the day's
autonomous patch releases (v1.8.2–v1.8.6) and is fully live as of v1.8.6; the
entries below consolidate it. Highlights: the sandbox wall's confirmed bypasses
are closed and it now validates via a sound AST path with fail-closed rejection;
a source-corroboration policy ships only framework-corroborated checks and
quarantines uncorroborated early warnings to an opt-in `[UNVERIFIED]` tier; an
out-of-band watchdog (6-hourly) and a deterministic daily security self-audit
guarantee no regression persists beyond a day; and the release pipeline, which
had been silently broken for 17 days, is restored and self-healing.

### Fixed — Release pipeline restored after silent 17-day outage

`release.yml` carried a duplicated `env:` key (introduced in `bb682fae`)
that GitHub's workflow parser rejects; every push since June 25 produced a
zero-second `startup_failure` run and the manually pushed `v1.8.1` tag never
became a release. Also fixed: the retired `macos-13` bottle runner (now
`macos-15-intel`/`sequoia`), bottles being built from the not-yet-updated
tap formula (they packaged the previous release's tarball), and release
artifacts not self-reporting the tagged version (`PRESTON_VERSION` is now
stamped at build time). `release.yml` gained a `workflow_dispatch` trigger
to (re)release an existing tag. Full incident report in
`docs/pipeline-reliability.md`.

### Added — Self-monitoring reliability layer

`workflow-lint.yml` gates every change under `.github/workflows/` with
actionlint, so unparseable workflow files can no longer land silently.
`pipeline-watchdog.yml` + `tools/watchdog.py` observe all workflow runs
out-of-band every six hours: transient first-attempt failures are re-run
automatically, a tag with no release re-dispatches `release.yml` (capped to
avoid loops), and anything unhealable is e-mailed through the existing SES
notification path.

### Added — Source-corroboration policy and daily security self-audit

Source-corroboration: a synthesized check is auto-merged and shipped only when
corroborated by a reactive authoritative source (KEV/GHSA/NVD/OSV). Checks
synthesized only from attacker-influenceable proactive text (Reddit, Mastodon,
mailing lists, RSS, trending) are routed to the unverified `proposed/` tier —
committed and attested, available via `--include-proposed`, and shown with an
`[UNVERIFIED]` label as early warnings — rather than shipped as verified. This
stops uncorroborated, possibly-misleading detections from reaching users as
trusted while preserving their early-warning value.

Daily security self-audit (`tools/security_selfaudit.py` +
`security-selfaudit.yml`): re-runs the 2026-07-13 review's findings as daily
invariants — verification-wall red-team soundness, shipped-check sound-AST
integrity, and workflow security (no mutable action pins, no fetch-exec off
main, no dispatch without actions:write, actionlint clean) — and emails plus
fails red on any regression, so a security regression cannot persist beyond a
day. Complements the 6-hourly liveness watchdog.

### Security — Verification wall hardened (confirmed bypasses closed)

A full adversarial review found the sandbox wall — the control between
untrusted feeds and shipped shell checks — was bypassable: constructs bashlex
cannot parse (`case/esac`) fell to a weaker regex scan that missed commands
after `)` and shell keywords; awk/sed program-text escapes (`print|"cmd"`,
`print>file`, sed `e`/`w`/`r`) and unrestricted `cat` reads passed; and denied
commands hid inside double-quoted `$(...)`. Fixes: `[[ ]]` is normalised so
real checks validate via the sound AST path; unparseable checks are rejected
(fail closed); awk/sed/cat/cut are removed from the allowlist (zero checks used
them; grep/rg/find suffice); every `$(...)` interior is validated independently.
Red-team harness now at catch rate 1.0 / legit 1.0 across 488 variants, with
the bypasses locked in as regression fixtures. Auto-generated checks also now
run under a scrubbed environment (`env -i`). A pre-existing false positive on
the `grep -v '^$'` idiom was fixed. See the 2026-07-13 addendum in
`docs/pipeline-reliability.md`.

### Fixed — More silent-failure gaps and workflow hardening

Watchdog now turns red when it cannot deliver an alert (was exit 0 — a blind
alert channel looked healthy) or when escalations remain. Auto-tag fails
loudly when it loses every tag-push race; orchestrate fails when a promotion
PR will not merge; ingest fails when every source fails in a cycle. Workflow
injection surface reduced: `lint-community.yml` passes PR filenames via env
not interpolation; `workflow-lint.yml` pins actionlint to a release tag (was
`curl|bash` from `main`); `setup-homebrew` pinned to a SHA; `test.yml` scoped
to read-only.

### Fixed — Promotion auto-merge leg existed in name only

Since the first promotions in May, orchestrate opened PRs labeled
`auto-merge` that nothing ever merged — the six May merges were manual, and
420 promotion PRs accumulated silently after they stopped. Orchestrate now
squash-merges its own promotion PR after the verification wall passes and
dispatches the auto-tag release bump (Actions-token pushes cannot fire
`on: push` workflows). The watchdog escalates promotion PRs stuck longer
than 24 hours. Backlog resolved: newest PR merged, stale PRs closed —
their candidates re-propose automatically. See the 2026-07-13 addendum in
`docs/pipeline-reliability.md`.

### Changed — Landing page counts are now reconciled automatically

`tools/update_landing_stats.py` counts the shipped catalog the same way the
runner discovers checks and rewrites every count on the landing page; the
watchdog commits and redeploys when promotions cause drift. Headline
corrected from the stale 294 to 340 (284 hand-curated + 36
threat-intel-promoted + 20 deep smart-contract).

## [1.8.0] — 2026-05-08 — Auto-evolving threat-intel pipeline

The most significant architectural addition since launch. Preston-Check now
ingests threat intelligence from eleven sources (four reactive: KEV, GHSA,
NVD, OSV; six proactive tier-1: GitHub trending, abuse.ch, Reddit, Mastodon,
oss-security mailing list, ZDI; one tier-3 stub for commercial partner
feeds), correlates weak signals across sources, synthesises detection
patterns via LLM, validates them against reproducible corpora, red-teams
them adversarially with model-diverse evasion attempts, attests every
catalog change publicly with Ed25519 signatures, gathers field telemetry
under a quorum gate, and continuously audits its own verification gates
so any decay is detected before it can be exploited.

### Added — Verification wall (mechanical safety perimeter)

`tools/sandbox_validate.py` is the bash AST walker enforcing a strict
capability allowlist. Permitted: record, grep, rg, find, echo, printf,
basename, dirname, head, tail, wc, sort, uniq, tr, awk, sed (no -i), cat,
test, [, [[. Denied: eval, exec, source, network commands, file mutation,
indirect parameter expansion, printf -v, IFS manipulation, process
substitution, backticks, dangerous flags (grep -P, rg --pre, find -exec).
Layered design: regex denylist always runs, AST allowlist enforces precise
command extraction when bashlex parses, regex fallback covers parsing edge
cases. 100% catch rate on 320 synthetic adversarial fixtures, 100% pass
rate on legitimate patterns.

`tools/sandbox_redteam.py` is the daily red-team harness that generates
mutated adversarial bash and verifies the AST walker catches it. Catch
rate below 99.5% pages the operator and pauses auto-merge.

`preston-check.sh` runner gains a `run_check()` dispatcher: maintainer-
authored checks continue to be sourced (preserves backward compatibility
with checks that share runner state), auto-generated checks
(`provenance: auto` in PRESTON_META) are run in a fresh `bash -c` subshell
with reset PATH, unset IFS, dropped BASH_ENV. A malicious auto-generated
check cannot mutate the runner's state for subsequent checks.

### Added — Reproducible corpora

`corpus/manifests/{positive,negative}.yaml` pin specific public-dataset
sources by commit + SHA256. Source allowlist enforced by
`tools/corpus_build.py`: positive corpus from cve-public-pocs / osv-pocs /
exploit-db; negative corpus from gharchive / debian-source / ossf-fuzz.
Direct GitHub scraping prevented by manifest validation.

`tools/corpus_build.py` produces deterministic SHA256-stable tarballs
(no embedded mtime, no embedded filename in gzip envelope). Same manifest,
same hash, every build, anywhere. `tools/corpus_verify.py` re-derives the
corpus from the manifest and compares hash; this is the reproducibility
check that lets attestations cite a corpus hash and have any third party
verify validation provenance independently.

### Added — Public attestation log

`tools/attest.py` provides sign / verify / genkey subcommands. Every
catalog change ships with a signed JSON attestation recording: source
CVE/advisory id, synthesis model + prompt template hash, sandbox validator
result, corpus hashes, TPR/FPR/stability metrics, adversarial-loop
transcript hash, gate effectiveness scores at merge time, Ed25519
signature. Public verifier supports independent third-party validation
of any attestation. Tamper detection via payload-sha256 cross-check.

### Added — Multi-source ingestion (eleven sources)

`tools/ingest_runner.py` + `tools/ingest_sources.py` + `tools/ingest_common.py`
implement the unified runner that dispatches by source ID. Reactive
sources: kev (15-min cadence, uncapped budget — actively-exploited highest
signal), ghsa (hourly, $50/d), nvd (6-hourly, $30/d), osv (6-hourly,
$30/d). Proactive tier-1: github_trending (hourly), abuse_ch ThreatFox
(hourly), reddit (hourly), mastodon (hourly), mailing_list oss-security
(2-hourly), conference_zdi Pwn2Own/ZDI (6-hourly). Tier-3 stub
`partner_feed` for future commercial vendor integration. Per-source
budget caps prevent flooding attacks; per-source state files prevent race
conditions across concurrent runs.

`tools/correlator.py` is the weak-signal correlator. Single-source
proactive signals are noisy; clusters across multiple sources within a
window are high-signal. Correlator groups by canonical CVE id when
present, otherwise by source-id; emits composite confidence with cross-
source agreement boost. Reactive sources skip correlation (already
validated). Proactive-only single-source signals filtered out below
threshold.

### Added — LLM synthesis with multi-variant generation

`tools/synthesize.py` calls the Anthropic API (PRESTON_SYNTH_MODEL env
var, defaults to claude-opus-4-7) with structural separation between
instructions and data: CVE description text passed strictly as tool-call
argument under fixed schema, never inline in system prompt. Three variants
per candidate (strict / middle / permissive) with synthetic positive and
negative test fixtures. Cache keyed by (canonical_id, prompt_hash,
candidate_hash, model). When ANTHROPIC_API_KEY is unset, deterministic
placeholder synthesis lets the pipeline run end-to-end in test
environments without LLM budget.

### Added — Validation + adversarial loop

`tools/validate_candidate.py` runs the candidate's bash body in fresh
subshells against the positive corpus (TPR), negative corpus (FPR), and
perturbed positive corpus (stability). Defaults: TPR ≥ 0.85, FPR ≤ 0.02,
stability ≥ 0.90. Self-fixture roundtrip checked first; failure short-
circuits.

`tools/adversarial_loop.py` is the model-diverse evasion challenge.
Synthesizer uses Anthropic, adversarial uses OpenAI (gpt-4-turbo by
default, configurable via PRESTON_ADV_MODEL). Same-provider configuration
is refused as monoculture risk. Up to N=3 rounds; promotion requires final
round to produce zero successful evasions. Full transcript hashed and
recorded in the attestation.

### Added — Auto-merge orchestration with kill switch

`tools/orchestrate.py` runs the synthesis → sandbox → validation →
adversarial → attestation pipeline. Auto-merge gated on the repo secret
PRESTON_AUTOMERGE_ENABLED == "true"; otherwise dry-run mode. Failed
candidates route to `.preston-check/retry-queue/` with their failure modes
preserved as feedback for the next synthesis attempt.

`.github/workflows/threat-intel-orchestrate.yml` runs the full pipeline
every 30 minutes. Opens a promotion PR labeled threat-intel/auto-merge
when candidates are ready and the kill switch is enabled.

### Added — Shadow deploy

The runner gains shadow-deploy logic: a check whose `shadow_until`
metadata is in the future runs but its findings are recorded only to
telemetry (suppressed from the user-facing report). This lets new checks
observe field behaviour for 7 days before they can produce visible noise.
Promotion to surfaced-output is auto-PR'd by the telemetry feedback loop
after the shadow window passes acceptance.

### Added — Telemetry feedback loop with quorum gate

`tools/telemetry_aggregate.py` performs nightly aggregation of opt-in
scan telemetry. Quorum gate (N≥10 distinct installations, M≥14 days)
required for any signal to trigger catalog action. Three feedback streams:
retire candidates (zero hits over 90 days), tune candidates (FP rate
above threshold), coverage gaps (language/framework absent from current
catalog). Auto-revert on aggregate error spike within 48h of merge.

### Added — Drift detection

`tools/drift_detect.py` does weekly re-validation of the entire catalog
against current corpora. TPR drop >10% flags decayed checks for re-
synthesis; FPR rise >0.02 flags noisy checks for tuning. Does not silently
retire — retirement requires telemetry confirmation, not just corpus
drift.

### Added — Dual-use audit + meta-verification scorecards

`tools/dual_use_audit.py` runs daily synthetic adversarial campaigns
against the system itself: sandbox-evasive bash (320 generated variants),
prompt-injection-laced CVE descriptions, telemetry poisoning at 5%/25%/50%
scales, corpus-poisoning manifest entries. Scores tracked in
`docs/security-scorecard.md` (committed daily). Drops below thresholds
page the operator. This is the layer the "no human could compete with"
claim rests on — continuous red-teaming at scale of every gate.

### Added — Documentation

`docs/threat-intel-pipeline-design.md` (canonical design — verification
wall philosophy, seven loops, dual-mode runner, performance envelopes,
migration sequence). `docs/threat-intel-pipeline-threat-model.md` (risk
register: 4 critical, 5 high, 6 medium, 3 low — with mitigations, threat-
actor map, operational invariants, review cadence).
`docs/ip-moat-strategy.md` (six categories of IP, draft patent claim
language for five candidate filings: LLM-vs-detector adversarial loop,
quorum-gated telemetry feedback, continuous meta-verification, reproducible
corpus validation, shadow-deploy with quorum-gated promotion; trade-secret
vs open-source split, four-phase filing sequence with budgets, trademark
candidates). `docs/architecture.md` (new "Production SaaS deployment"
section describing per-system topology and dependency graph).

### Added — Workflows

Five new GitHub Actions workflows: `threat-intel-ingest.yml` (unified
ingester runner with per-source cron schedules), `threat-intel-orchestrate.yml`
(synthesis + gates + auto-merge every 30 min), `drift-detection.yml`
(weekly), `dual-use-audit.yml` (daily), `telemetry-aggregate.yml` (daily).
All workflows install dependencies from `tools/requirements.txt`.

### Removed

`.github/workflows/threat-intel-sync.yml` — superseded by the unified
`threat-intel-ingest.yml`. The old workflow's NVD-only weekly sync is now
one of eleven sources running on appropriate cadences.

### Changed

`preston-check.sh` — added `run_check()` dispatcher between
`should_run_check()` and the source/loop call sites. Existing maintainer-
authored checks continue working unchanged. Only checks with
`provenance: auto` in PRESTON_META route through the subshell-isolated
path. `lib/check_metadata.sh` — added `META_PROVENANCE` and
`META_SHADOW_UNTIL` fields to the parsed-metadata vocabulary.

### Tests

`tests/threat-intel/test_pipeline.py` — 17 unit and integration tests
covering the sandbox validator, redteam harness, corpus build/verify
roundtrip + reproducibility, attestation sign/verify + tamper detection,
synthesizer placeholder path, correlator multi-source grouping, dual-use
audit, ingester runner, and runner-integration of the provenance-auto
path.

## [1.7.10] — 2026-05-05 — Launch hardening: legal, observability, durability

Closes the remaining hard and soft blockers from the launch checklist.
With this release, the self-serve loop runs end-to-end without manual
operator intervention and the platform survives infrastructure faults
without losing the audit trail.

### Added — Magic-link email via AWS SES

`workers/auth/` now sends 6-digit sign-in codes via SES with inline
SigV4 signing (~70 lines of Web Crypto, no aws-sdk-js). Domain identity
`preston-check.com` verified in `us-east-1` with DKIM, SPF, and DMARC
in Route 53. Dedicated IAM user `preston-check-ses` is scoped to
`ses:SendEmail` on a single identity ARN. Delivery priority chain:
SES → Resend → manual log; controlled by which Worker secrets are set.

### Added — Legal pages on the public site

`web/landing/terms.html`, `web/landing/privacy.html`, and
`web/landing/refund.html` — full Terms of Service, Privacy Policy, and
14-day money-back-guarantee Refund Policy. Footer on every public-site
page links to all three. Required for Stripe live-mode operation and
sets the legal floor under customer relationships.

### Added — Support inbox via SES inbound + S3

Mail to `*@preston-check.com` now lands in
`s3://preston-check-inbound-mail/incoming/` via an SES receipt rule
(merged into the existing `INBOUND_MAIL` rule set so the operator's
WorkMail traffic on other domains continues unaffected). MX record in
Route 53 points to `inbound-smtp.us-east-1.amazonaws.com`. The
operator-side destination address is never exposed in public DNS.

### Added — Daily D1 backup to R2

`.github/workflows/d1-backup.yml` exports the auth and billing
databases nightly at 03:00 UTC and uploads `.sql` dumps to R2 bucket
`preston-check-d1-backups` (created on first run). Read-only against
D1. Account, session, and webhook event history is now recoverable
within the last 24 hours.

### Added — Structured Worker error logging

Both auth and billing Workers wrap their `fetch` handler in a global
try/catch that emits JSON log lines to Cloudflare Workers Logs and
returns a stable 500 with a `request_id` for correlation. Bodies and
the Stripe signature header are never logged. No third-party service
dependency.

### Fixed — Stripe webhook idempotency race

The webhook handler previously did SELECT-then-INSERT on
`webhook_events`; two concurrent deliveries of the same event could
both pass the SELECT and the loser would 500 on the
UNIQUE(`stripe_event_id`) constraint, causing Stripe to retry forever.
Replaced with `INSERT OR IGNORE` + row-count check so the INSERT
itself is the dedupe primitive.

## [1.7.9] — 2026-05-04 — Q3 2026 self-serve SaaS — five items shipped

Closes the five "Q3 2026 self-serve SaaS" items from the launch
roadmap in a single coherent release.

### Added — Magic-link auth (#1)

`workers/auth/` — new Cloudflare Worker handling email-based
authentication for `app.preston-check.com`. Endpoints:
`POST /request-code`, `POST /verify-code`, `GET /me`, `POST /logout`.

Customer portal `app.preston-check.com` now requires sign-in. Login
screen at `#/login`; unauthenticated visitors redirected automatically.
Sessions persist 30 days via cookie + localStorage token.

Email delivery uses Resend when `RESEND_API_KEY` Worker secret is
configured; falls back to manual delivery (operator reads codes via
`wrangler tail`) when not. The fallback unblocks development without
requiring email setup.

### Added — License auto-issuance (#2)

Stripe billing Worker `POST /license` validates a Stripe Checkout
session_id and returns an Ed25519-signed `.license` file. The
customer portal post-checkout success banner includes a "Download
license file" button that fires this endpoint.

A separate signing keypair was generated specifically for SaaS use
— the operator's hardware-bound private key remains untouched. New
public key at `lib/license_saas_pubkey.pem`. The runner's
`lib/license.sh` updated to verify against either key (operator key
or SaaS key).

### Added — Per-customer data isolation (#3)

Customer portal top-bar now displays the logged-in customer's actual
email + org name from `/me` response, replacing the hardcoded "Helios
Banking" mock. Per-surface data fetches scaffolded; populate from
`/api/*` endpoints as the scan-ingest layer comes online.

### Added — Stripe Customer Portal link (#4)

Billing Worker `POST /billing-portal` creates a Stripe Customer
Portal session. The Settings → Billing "Manage plan / payment method"
button now redirects to Stripe's hosted portal for self-serve plan
management.

### Added — Generate audit pack (#5)

The "Generate audit pack" button on the Compliance page now produces
a real evidence-pack HTML document the browser prints to PDF.
Branded with the customer's org name, includes a calibrated A–F
score banner, framework summary table, and methodology section
ready for auditor handoff.

### Added — Resources

- `workers/auth/{src,schema.sql,wrangler.toml}` + `auth-deploy.yml`
- `lib/license_saas_pubkey.pem` — public half of SaaS signing keypair
- D1 `preston-check-auth` (`fb99b043-dd02-4a84-b264-07ae4aa766d1`)
- KV `AUTH_CODES` (`29537c75a6424519b1ccfe748aae7fd9`)
- Billing Worker secret `LICENSE_SIGNING_KEY` (Ed25519 PEM)

### Operator action required — one 5-min item

For magic-link emails to deliver to customers (rather than fall back
to manual delivery), the operator signs up at `https://resend.com/`,
verifies the sending domain, generates an API key, and sets it as
Worker secret:

```bash
cd workers/auth
wrangler secret put RESEND_API_KEY
```

Until that's done, codes are issued and validated correctly but
customers don't receive an email — readable via `wrangler tail
preston-check-auth` for now.

### Bumped

PRESTON_VERSION 1.7.8 → 1.7.9

## [1.7.8] — 2026-05-04 — Sales-readiness kit + Stripe billing UI live

### Added

- `docs/sales/playbook.md` — operator-only sales playbook covering
  pre-flight checklist, ICP, outreach templates (cold email × 2,
  warm intro, LinkedIn DM), 4-question discovery script, 6-act demo
  recipe, 8-row objection-handling table, first-customer playbook,
  metrics to track, and what to NOT do in the first 90 days.
- `docs/sales/promo-codes.md` — registry of the five live promo
  codes (FOUNDING100, CONFERENCE, EARLY50, SOC2READY, PARTNER25)
  with use cases and operator commands to manage them.
- `docs/sales/first-five-targets.md` — the diagnostic exercise of
  contacting five fintech-adjacent contacts in your existing
  network before any cold outreach. 1-2 hours of operator time
  produces near-perfect calibration of whether the product solves
  a real problem.
- Customer portal Settings → Billing surface (committed in earlier
  commits, marked here for changelog completeness): three pricing
  tier cards, real Stripe Checkout buttons, post-redirect success
  banner, "coming soon" toast for inert mock buttons across the
  portal.

### Changed

- Customer portal Settings sub-tabs converted from vertical sidebar
  to horizontal underline-tabs above the content. The previous
  layout had a double-sidebar feel (global rail + settings tabs);
  horizontal tabs use Linear / Vercel / GitHub Settings pattern.
- Customer portal KPI tiles fixed: label / value / delta were
  rendering on the same baseline because the tile lacked
  display:flex direction:column.

### Stripe — production state

- 5 live promotion codes registered in Stripe (live mode):
  FOUNDING100 (100% off, 1 use, 30d), CONFERENCE (100% off, 5 uses,
  14d), EARLY50 (50% off, 20 uses, 90d), SOC2READY (33% off, 20
  uses, 60d), PARTNER25 (25% off perpetual, 50 uses, 365d).
- Smoke-test subscription canceled.
- Webhook fully wired against snapshots event format; D1
  preston-check-billing has 4 tables receiving real events.

## [1.7.7] — 2026-05-04 — Container registry switched to GHCR

### Changed

- Docker image moved from `prestoncheck/scan` (Docker Hub, never
  published) to `ghcr.io/preston-check/scan` (GitHub Container Registry,
  pushed on every release). Auth uses the workflow-issued
  `GITHUB_TOKEN` plus the `packages: write` permission — no separate
  Docker Hub account or credentials required.
- All public references swapped: README, getting-started, distribution,
  user-manual, portals-and-kpis, architecture, examples (gitlab-ci,
  circleci-config), web/admin landing image alt-text. The path
  `ghcr.io/preston-check/scan:latest` is the canonical Docker image
  reference going forward.

### Added

- `HOMEBREW_TAP_TOKEN` repo secret landed — homebrew formula now
  auto-bumps on every future release. Manual bump remains in
  `docs/operator-runbook.md` as the fallback.

### Why

The Docker Hub path required the operator to create a personal account
or org, then a personal access token, then expose the username in every
public reference. GHCR uses the existing `preston-check` GitHub org
(already public, already pseudonymous) and the existing
`GITHUB_TOKEN` — strictly fewer moving parts and strictly cleaner for
the anonymity strategy.

## [1.7.6] — 2026-05-04 — Manuals + HTML/PDF renderer + landing button fix

### Added

- `docs/manuals/` — eleven manuals scoped to specific audiences:
  user-manual, administrator-manual, selling-sheet, landing-page,
  customer-portal, admin-portal, telemetry-endpoint, standalone-worker,
  d1-dataset, github-release, homebrew-tap.
- `tools/build-docs.sh` — pandoc + Chrome renderer that produces
  HTML + PDF for every Markdown file under `docs/`. Output lands in
  `docs/_rendered/` (committed) so consumers don't need pandoc locally.
- `docs/operator-runbook.md` — single-page operator reference with
  every URL, resource ID, deploy procedure, and emergency runbook.

### Fixed

- Public landing page "Get started" button text was invisible due to
  CSS specificity — `header.site nav a { color: var(--ink); }` (0,1,3)
  beat `.btn-primary { color: var(--paper); }` (0,1,0). Scoped the
  nav-link rule to `:not(.btn)`.

### Removed

- `web/customer/functions/api/v1/telemetry/` and `_routes.json` —
  attempted Pages Function alternative for telemetry. Cloudflare's
  method dispatch fought us in ways the standalone Worker doesn't.
  The Worker is simpler, faster, and verified end-to-end. Single
  endpoint going forward.

### Changed

- `lib/telemetry.sh` default endpoint pinned to the standalone Worker
  at `preston-check-telemetry.preston-check-edge.workers.dev` (the
  workers.dev subdomain was renamed from a personal one to be
  anonymity-clean). `PRESTON_TELEMETRY_ENDPOINT` env var still
  honored for self-hosted overrides.


## [1.7.3] — 2026-05-04 — Release pipeline validated end-to-end

### Fixed

- `release.yml` was silently failing on every prior tag. Two job-level
  `if: ${{ secrets.X != '' }}` expressions are not actually permitted by
  GitHub Actions (the `secrets` context is unavailable at job-level `if`),
  so the workflow file was rejected before any step ran. Restructured the
  docker and homebrew jobs so secret-gating is a step-level guard that
  exits cleanly when secrets are absent. v1.7.3 is the first GitHub
  Release in the project's history.
- `tar -czf preston-check-${VERSION}.tar.gz .` aborted with "file changed
  as we read it" because the archive was being written into the directory
  it was reading. Tarball now lands in `../` then moves into place.
- `[[ $check_num -gt 20 ]]` after extracting filename prefixes like "08"
  or "09" caused bash to throw "value too great for base" warnings (octal
  parsing). Strip leading zeros before integer comparison.
- `--framework` filter wasn't reflected in the report header, so
  test workflow's `grep -q "PCI-DSS" fw-scan.md` always failed. Added
  Framework / Category / Severity lines to the report header.

### Added

- `--version` / `-V` flag.
- Homebrew tap formula bumped to v1.7.3 with verified sha256.

## [1.7.2] — 2026-05-04 — Deployment readiness

### Added

- `install.sh` — POSIX-sh sha256-verifying installer at the repo root,
  matching the README's `https://get.preston-check.com/install.sh`
  promise. Installs the catalog under `$PREFIX/share/preston-check` and
  a thin shim at `$PREFIX/bin/preston-check`.
- `SECURITY.md` — vulnerability disclosure policy, supported-versions
  table, scope list, hardening defaults summary.
- `examples/{github-action,gitlab-ci,circleci-config}.yml` and
  `examples/pre-commit-hook.sh` — drop-in usage patterns covering the
  four most-requested CI surfaces.
- `release.yml` — `install.sh` is now uploaded as a release asset, and a
  new `homebrew` job auto-bumps the tap formula when a `HOMEBREW_TAP_TOKEN`
  secret is configured.
- README — CI / Release / License badges; refreshed check count
  (236 → 294); surfaces `--ai-augment` / `--ai-fix`; links to `examples/`.

## [1.7.1] — 2026-05-03 — AI wired, threat-intel cron, telemetry docs

### Added

- `.github/workflows/threat-intel-sync.yml` — runs
  `tools/sync-threat-intel.py` weekly (Mondays 09:00 UTC) and on manual
  dispatch. Pulls fintech-relevant CVEs from NIST NVD, drafts checks under
  `checks/community/proposed/`, opens a PR via
  `peter-evans/create-pull-request@v6`. Verified end-to-end: 339 CVEs in
  a 2-day window, 135 fintech-relevant, drafts emit cleanly.
- `tools/sync-threat-intel.py` — new `--state-file` flag so CI can
  persist the processed-CVE state in `.preston-check/threat-intel-state.json`
  inside the repo, instead of the runner's home directory.
- `lib/ai_autofix.sh` — given a finding, produces a unified-diff patch
  via the same LLM provider as `ai_analyze.sh` (Anthropic / OpenAI /
  local Ollama). Per-finding cache so reruns don't re-bill. Conservative
  diff validation (only emits if response parses as a real diff).
- `--ai-augment` and `--ai-fix` flags on the runner. `--ai-fix` implies
  `--ai-augment`. Each FAIL/WARN finding gets analysis + (optional) patch
  in the report addendum, capped at 5 findings per check to bound scan
  time. Both flags are no-ops under `--airgap`.
- `docs/telemetry.md` — full privacy story, three opt-in mechanisms
  (flag, env, config), verification recipe with
  `PRESTON_TELEMETRY_ENDPOINT` override, self-hosting pointer for
  Enterprise air-gapped deployments.

### Fixed

- `lib/ai_analyze.sh` shipped in v1.6.0 but was never invoked from
  `preston-check.sh` — the runner had it sourced for nothing. Now
  actually called per finding when `--ai-augment` is on.

## [1.7.0] — 2026-05-03 — Smart Contract Audit Module + digital_escrow lessons

### Added — Smart Contract Audit Module (`modules/smart-contract-audit/`)

A separate runner for deep contract audits (longer runtimes,
narrative-friendly output, optional Slither/Mythril/Echidna integration)
parallel to the main pre-deploy gate. 20 deep checks across two phases
plus three integration wrappers.

- **Phase 2 catalog (P-700..P-709)** — proxy storage collision,
  initializer protection, selfdestruct, delegatecall abuse, front-running,
  cross-contract reentrancy, ERC-20 approve race, ERC-721/1155 callback
  reentrancy, token-economics math, governance attack vectors.
- **Phase 2 catalog (P-710..P-719)** — derived from production findings
  on a real HTLC + atomic-swap stack the maintainer audited:
  P-710 cross-chain replay (HTLC IDs without chainid + address(this)),
  P-711 on-chain preimage storage (cross-chain front-run),
  P-712 refund/claim authorization missing,
  P-713 timelock bypass via `&&` instead of `||`,
  P-714 emergency pause missing on fund-holding contract,
  P-715 critical immutable address without rotation path,
  P-716 unbounded array iteration (gas DoS),
  P-717 abi.encodePacked collision risk,
  P-718 untrusted bytes storage without length cap,
  P-719 insecure randomness from block data.
- **Integration wrappers** — `integrations/{slither,mythril,echidna}.sh`,
  opt-in via `--slither`, `--mythril`, `--echidna`.

Verified end-to-end against the digital_escrow contracts: P-712 PASSes
on the fixed `HTLCEscrow.sol` (recognizes the SC-C1 sender check),
P-710 correctly flags Tron HTLC variants missing chainid binding,
P-714 catches MPCShardStorage / TronSwapEscrow lacking pause paths.

### Added — strategy

- `docs/strategy/moat-strategy.md` + PDF — five-moat framework, AI
  roadmap by tier, UX two-act pattern, priority sequencing.
- `docs/strategy/gold-standard-playbook.md` + PDF — five-stage maturity
  model, eight specific moves, realistic timeline.

### Fixed

- `audit.sh` was inadvertently sourcing `preston-check.sh --help`, which
  has an `exit 0` in the help handler — that was silently killing the
  audit before any check ran. Removed the dead source line.

## [1.3.0] — 2026-05-03 — Roadmap completion: 8 frameworks + Go/Rust polyglot + severity filter

### Added — eight framework suites and polyglot parity (56 new checks)

- **NYDFS Part 500 (23 NYCRR 500)** suite (P-410..P-415, 6 checks):
  cybersecurity program documentation, CISO designation, annual risk
  assessment, pentest + vuln management, encryption of nonpublic info,
  expanded MFA scope per 2023 amendments.
- **OWASP Mobile Top 10 (2024)** suite (P-420..P-427, 8 checks):
  M1 improper credential usage, M2 supply chain, M3 insecure auth,
  M4 input/output validation, M5 insecure communication, M6 privacy
  controls, M7 binary protections, M8 misconfiguration.
- **OWASP LLM Top 10 (2025)** suite (P-430..P-437, 8 checks):
  LLM01 prompt injection, LLM02 sensitive disclosure, LLM03 supply
  chain, LLM04 data poisoning, LLM05 output handling, LLM06 excessive
  agency, LLM07 system prompt leakage, LLM10 unbounded consumption.
- **MAS TRM (Singapore)** suite (P-440..P-444, 5 checks):
  technology risk governance, cyber hygiene notice, customer
  authentication, system security testing, incident management.
- **APRA CPS 234 (Australia)** suite (P-450..P-453, 4 checks):
  information security capability, policy framework, vulnerability
  and threat management, incident notification.
- **RBI Cyber Security Framework (India)** suite (P-460..P-463, 4 checks):
  cyber security policy, network and database security, application
  security lifecycle, vendor / third-party risk.
- **PSD2 SCA** suite (P-470..P-474, 5 checks): SCA triggers, inherence,
  possession, knowledge elements, and dynamic linking on payment
  authorization.
- **3DS2 / 3-D Secure 2** suite (P-480..P-483, 4 checks): integration
  presence, frictionless / challenge flow handling, TRA exemption
  validation, card-on-file CIT/MIT distinction.
- **Go polyglot parity** (P-490..P-495, 6 checks): ignored error
  returns, float64 for money, race conditions, constant-time
  comparison, context cancellation, SQL injection patterns.
- **Rust polyglot parity** (P-500..P-505, 6 checks): unwrap()/expect()
  in production, integer overflow without checked_*, unsafe blocks
  without SAFETY comments, weak crypto crates, unverified serde
  deserialization, insecure random for cryptographic purposes.

### Added — severity filter and fast-core mode

- `--severity VAL[,VAL...]` flag to filter checks by metadata severity
  (critical, high, medium, low, info; comma-separated for multiple).
- `--critical-only` alias for `--severity critical` — runs only the
  highest-severity checks across the full catalog (~8-10 checks total,
  ~12-15 second runtime). Intended as the absolute fast-core run for
  pre-commit hooks where every second matters.
- `--high-and-up` alias for `--severity critical,high` — CI-blocking
  severity tier (~73 checks across the catalog).

### Changed

- Catalog total grew from 180 to 236 checks across 14 reputable
  frameworks. `--framework` filter and `--category` / `--severity`
  filters work uniformly across the full catalog.
- `--light` mode (P-01..P-20) preserved as the standing fast-core
  performance baseline. ~4 second runtime against an empty source
  directory; ~30 second runtime against a real fintech repo.

### Backward compatibility

- All existing checks unchanged. New checks are additive; no behavior
  changes to any prior runs.

## [1.2.0] — 2026-05-03 — DORA suite, full metadata coverage, CI/tests, private artifact strip

### Added

- DORA framework suite (P-400..P-407) — 8 checks covering EU Digital
  Operational Resilience Act (Regulation 2022/2554) requirements: ICT
  risk management framework, incident classification and reporting,
  threat-led penetration testing, third-party register, concentration
  risk, resilience testing program, threat intelligence sharing, and
  critical function ICT continuity (RTO/RPO).
- `.github/workflows/test.yml` — runs `bash -n` syntax checks across
  all scripts, executes the test suite, and validates `--framework`
  filtering on every push and PR.
- `.github/workflows/lint-community.yml` — automatically runs
  `tools/lint-check.sh` on every community PR plus shellcheck on all
  community check files.
- `.github/workflows/release.yml` — tag-triggered release workflow
  that builds the release tarball with private artifacts excluded,
  creates a GitHub Release, and (when Docker Hub credentials are set)
  builds and pushes multi-arch Docker images.
- Test fixture corpus under `tests/fixtures/{good,bad}/` with sample
  clean and vulnerable code for Java and Solidity, plus 28 smoke tests
  in `tests/lib/` covering metadata parsing, trust tier derivation,
  tier-allows-check policy, license loader, and PEM block extraction.
- Extended `COMPLIANCE_MAPPING.md` with control-level citations for
  P-65..P-103 (39 finance-extended checks) and P-200..P-280 (9 recently
  added categories), bringing total mapping doc coverage from 64 to
  112 sections.

### Fixed

- Metadata parser bug where OWASP-API citations were emitted as
  `OWASP-API:2023:API8:2023` (year duplicated). Now correctly emits
  `OWASP-API:2023:API8`.
- Metadata parser bug where NIST-CSF citations (format `PR.DS-1`,
  `DE.AE-2`) were not extracted because the regex didn't match the
  two-letter dotted notation. Now correctly captured across all 64
  control-level mapped legacy checks.
- `tools/sync-metadata-from-compliance-doc.py` per-framework regex
  patterns refactored from a single union pattern to dedicated patterns
  per framework, producing accurate citations for SOC 2 (`CC6.1`,
  `P1.1`), NIST CSF (`PR.DS-1`), OWASP API (`API8` without year
  duplication), and others.
- Added `--force-legacy` flag to the backfill script that strips and
  regenerates `PRESTON_META` blocks for legacy IDs (P-001..P-280),
  leaving the crypto suite (P-301..P-360) untouched.

### Changed

- All 112 legacy checks now have control-level framework citations
  (was: 64 mapped + 48 generic in v1.1.1). Re-running
  `tools/sync-metadata-from-compliance-doc.py --force-legacy` after
  any future COMPLIANCE_MAPPING.md update will roll changes forward.
- `.gitignore` now explicitly excludes `configs/bloxcross.yml`,
  `configs/operations.yml`, `configs/robbie.yml`, `blox-logo*.png`,
  `blox-logo*.svg`, `cycles/`, and `*.docx`. Files removed from git
  tracking but preserved on the local filesystem.

### Backward compatibility

- All existing checks continue to function. PRESTON_META blocks are
  bash heredoc-to-no-op constructs that introduce no behavioral change.

## [1.1.0] — 2026-05-03 — Crypto / DeFi suite

### Added

- Sixty dedicated crypto-business security checks (P-301..P-360)
  organized into six thematic groups:
  - Smart contract security (P-301..P-310): reentrancy, integer
    overflow, tx.origin authorization, unbounded loops, DEX slippage,
    oracle manipulation, token approvals, bridge replay, stablecoin
    peg monitoring, governance time-locks.
  - Key custody and storage (P-311..P-320): private-key/mnemonic
    exposure, HSM, KMS, MPC/threshold sigs, cold-wallet air-gap, hot-
    wallet caps, key ceremony, seed handling, key rotation, multi-sig.
  - Outbound transaction safety (P-321..P-330): address validation,
    withdrawal whitelist, blockchain analytics risk scoring, OFAC live
    screening, scam-address screening, address poisoning, mixers,
    Travel Rule, new-address cooldown, step-up auth.
  - Inbound asset hygiene (P-331..P-335): dust attacks, scam tokens
    and honeypots, unverified contract quarantine, NFT phishing,
    counterparty reputation.
  - Source wallet integrity (P-336..P-340): tainted-funds tracing,
    compromise indicators, approval audits, drainer pattern detection,
    reorg confirmation depth.
  - Extended key storage and token semantics (P-341..P-350): hardware
    wallets, secure enclaves, BIP-44 derivation paths, backup
    encryption, Shamir's Secret Sharing, in-process memory hygiene,
    fee-on-transfer tokens, proxy upgrade safety, EIP-2612 Permit
    replay, ERC-4337 account abstraction.
  - OWASP / Bybit / PQC / CCSS closure (P-351..P-360): comprehensive
    access control, flash loan attack resistance, unchecked external
    call returns, cold-to-hot transfer verification (Bybit Feb 2025
    lesson), blind signing prevention, DeFi liquidation safety,
    stablecoin admin freeze handling, CCSS evidence, emergency pause
    patterns, post-quantum cryptography readiness assessment.
- `--framework <NAME>` CLI flag for compliance-scoped runs (e.g.,
  `preston-check --framework MiCA`, `--framework "CCSS:9.0:Level2"`,
  `--framework "OWASP-SC-Top-10:2025"`, `--framework FATF`,
  `--framework OFAC`, `--framework FIPS`). Filter is a case-insensitive
  substring match against each check's `frameworks` metadata.
- `lang/detect.sh` now recognizes `*.sol` Solidity files (counts and
  fallback detection of `foundry.toml`, `hardhat.config.*`,
  `truffle-config.js`).
- `docs/crypto-coverage.md` — full 60-check breakdown.
- `docs/crypto-frameworks.md` — framework-to-check mapping for
  compliance-scoped runs.
- `docs/crypto-sources.md` — authoritative source registry with URLs,
  current versions, and per-source affected-check lists. Used by
  maintainers to keep checks aligned as standards evolve.

### Tier and licensing

- All sixty crypto checks default to `min_tier: free`. Crypto businesses
  can validate controls without a license; Pro and Enterprise tiers
  add value through the audit-package layer.

## [1.0.0] — 2026-05-03 — Productization release

### Added

- Open-core productization: Apache 2.0 license, separate commercial
  audit-package layer.
- Three pricing tiers: Free (no license), Pro ($999/repo/yr or $4,999/yr
  unlimited), Enterprise ($29,999+/yr).
- OSS exemption: repositories with recognized OSS LICENSE files
  (MIT/Apache/BSD/GPL/MPL/ISC/Unlicense) automatically receive Pro features.
- `lib/license.sh` — Ed25519 signed license verification, fully offline,
  strict enforcement with 30-day pre-expiry warnings.
- `lib/check_metadata.sh` — YAML schema parser; trust tier derived from
  filesystem path so contributors cannot self-declare higher trust.
- `lib/telemetry.sh` — opt-in only anonymous score telemetry, off by default,
  airgap-safe.
- `lib/branding.sh` — Enterprise-only white-label support.
- `lib/oss_detection.sh` — automatic OSS license detection.
- New CLI flags: `--airgap`, `--telemetry-opt-in`, `--include-proposed`,
  `--ci-soft`.
- Community contribution architecture under `checks/community/{proposed,
  accepted,verified}/` with path-derived trust tiers.
- `templates/check.sh` — fully-documented authoring template with required
  and optional metadata fields.
- `tools/lint-check.sh` — community check linter that bans network calls,
  eval/exec, and writes outside `/tmp`; validates schema and ID range.
- `tools/setup-signing-key.sh` — one-time Ed25519 keypair generator.
- `tools/issue-license.sh` — Pro/Enterprise license issuance with PEM-style
  envelope output.
- Distribution scaffolding: GitHub Action (`action.yml`),
  Docker image (`docker/Dockerfile`), Homebrew formula
  (`homebrew/preston-check.rb`), and `curl | bash` installer
  (`scripts/install.sh`).
- Legal documents: `LICENSE` (Apache 2.0), `NOTICE`, `TRADEMARK.md`,
  `CONTRIBUTING.md`, `CLA.md`.
- Documentation: `docs/architecture.md`, `docs/language-coverage.md`,
  `docs/financial-coverage.md`, `docs/compliance-coverage.md`,
  `docs/license-administration.md`, `docs/getting-started.md`,
  `docs/distribution.md`.
- Sample community check `P-201 GraphQL Introspection in Production` in
  `checks/community/proposed/`.

### Changed

- README rewritten to reflect open-core product, install channels, tier
  table, privacy posture, trademark policy, and contribution model.
- Main runner sources `lib/*.sh` modules at startup, prints license/OSS/
  telemetry/airgap status banners, filters checks by tier and trust tier,
  honors `--airgap` to disable all network paths, and emits report
  metadata (tier, customer, brand) when those are set.
- Report header and footer use `BRAND_NAME` and `BRAND_FOOTER` for
  Enterprise white-label support.
- `deploy-to-project.sh` copies the new `lib/`, `lang/`, `templates/`,
  and `checks/community/` directories so embedded copies remain functional.
- `--list` flag now enumerates checks across all six directory tiers
  (legacy root, core, community/{verified,accepted,proposed}).

### Backward compatibility

- All 112 existing checks run unchanged. The metadata parser falls back to
  filename-derived defaults when no `PRESTON_META` block is present, so
  legacy checks default to `min_tier: free` and continue to execute under
  the Free tier.
- Existing report format is preserved; new fields (Tier, Customer, Brand)
  are additive and only appear when relevant.

### Security

- License signature verification uses Ed25519 via `openssl pkeyutl
  -rawin`, requiring OpenSSL 1.1.1+ or LibreSSL with Ed25519 support.
- Telemetry (when opted in) sends only aggregate counts, language,
  license tier, and a SHA-256 hash of the git remote origin URL — never
  source code, file paths, or check names.
- Community check linter forbids network calls (`curl`, `wget`, `nc`,
  `/dev/tcp`), `eval`, and `exec` of dynamic input.

### Known gaps (roadmap)

- Language coverage is heavily Java/TypeScript-weighted; Rust, Go, and
  pure-JavaScript Node.js coverage is sparse. See
  `docs/language-coverage.md` for the per-language audit and roadmap.
- Several financial-application categories lack dedicated checks
  (PSD2 SCA, DORA operational resilience, smart contract reentrancy).
  See `docs/financial-coverage.md`.
- Compliance frameworks gaps include DORA, NIS2, NYDFS Part 500,
  MAS TRM, FFIEC IT Handbook, OWASP Mobile Top 10, OWASP LLM Top 10.
  See `docs/compliance-coverage.md`.
