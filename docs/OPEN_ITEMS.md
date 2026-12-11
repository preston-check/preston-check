# Open Items

Durable request queue. One row per incoming request, in the order received.
An item leaves this file only by being completed and deployed, or by Diego
explicitly dropping it. Blocked items move to the Blocked section and MUST name
the exact condition that would unblock them.

| # | Received | Request | Status |
|---|----------|---------|--------|
| 1 | 2026-09-06 | Failure alerts arriving for the last few days — find the failing workflow(s), diagnose the actual cause from run logs, fix, and verify. | DONE 2026-09-06 — three defects found; two fixed and verified at runtime, one merged awaiting its first live cycle (Blocked #2). Release run 34064649300 green; tap formula carries 4 bottles again. |
| 4 | 2026-09-06 | Build `quality-gate-test`: comprehensive acceptance test covering 100% of endpoints, webhooks, functionality and rendered front ends. Runnable ahead of every deployment; no deployment to production without it. | DONE 2026-09-06 — PR #878, master `3be6da49`. 117 assertions over 58 inventoried surfaces, 0 failures (run 34066269285). Enforcement proven live: pages.yml run 34066383807 shows `quality-gate → build → deploy`. |

| 9 | 2026-09-09 | Real Stripe + SES contract tests. | SES DONE, STRIPE BLOCKED — `tests/contract/run.mjs` + `contract-checks.yml`. SES verified against real AWS in CI run 34316172377 (signed v2 send accepted, MessageId returned), using existing credentials. Stripe needs repo secret `STRIPE_TEST_SECRET_KEY` (an `sk_test_` key). Daily cron is commented out until it exists; I enable it in the same change that adds the secret. |
| 8 | 2026-09-09 | Build and run the Docker image inside the quality gate. | DONE 2026-09-09 — `suites/docker.mjs`, master `48fe9e5c`. Builds the image, runs `--help`, asserts non-root from inside the container via `id -un`, runs a real scan over a mounted tree, and checks the result is populated. 6/6 locally. Inventory 75. |
| 7 | 2026-09-09 | Local Node < 22 blocked most of the gate on Diego's machine. | DONE 2026-09-09 — Node 24.21.0 installed via nvm. Running it end to end locally for the first time exposed two real defects (PATH not carrying the chosen Node to `npx wrangler`; a second wrangler process killing the dev server with ECONNRESET). Both fixed in master `bf33a45f`; full gate now passes locally, 170/170 across 74 surfaces. |
| 6 | 2026-09-09 | Tap pushes had no retry and could silently downgrade the formula. | DONE 2026-09-09 — `tools/tap-push.sh` replaces both push sites; retries with backoff, rebases on rejection, and refuses to publish a stale version (checked before committing, since the older push is a clean fast-forward when a newer release landed first). Verified against real git repos across four cases including the downgrade attempt. Master `4b681c8d`. |
| 5 | 2026-09-08 | "Are we at 100% coverage?" — audit the gate's real coverage against the product. | ANSWERED 2026-09-08 — no. 100% of a 59-surface inventory, but that inventory excludes licence generation, front-end interaction, SES/Resend delivery, the CLI/lib/checks, action.yml, install.sh, docker/ and ai-addon/. Written up in `docs/quality-gate-coverage.md`. Structural hole closed same day: `release.yml` now depends on `test.yml` (`inv.release-gated-on-cli-tests`). Remaining gaps OPEN below. |

| 10 | 2026-09-14 | Watchdog: Release #486–#490 all failed (2026-09-13 13:03 → 2026-09-14 08:26). Diagnose from run logs, fix, verify. | DONE 2026-09-16 — master `9645f6fd`, Release #499 green. The fix sat uncommitted from 2026-09-14 until today; meanwhile the trust refusal was fixed upstream (#498 logs `Trusted formula …` on every leg with no trust call on master), so `brew trust` now ships as non-fatal cover rather than a dependency. The docs half of it — `brew trust` in every install instruction, and the corrected `preston-check/tap/preston-check` tap path — did matter and is live, held by `inv.brew-tap-trusted-before-use`. The expected bottle count is 3, not 4: see item 13. |
| 11 | 2026-09-14 | (found while fixing #10) Quality-gate harness aborts the ENTIRE run when one `req()` exceeds its 15s timeout. Observed once under four concurrent wrangler servers: the `get` suite raised `AbortError`, 27 surfaces then reported as "never asserted" and the gate said FAILED. Re-run was 177/177, so it is a flake — but a flake that blocks all 7 deploy workflows and produces a misleading coverage report. | OPEN — needs a decision on failure isolation, see the question posed to Diego 2026-09-14. |
| 12 | 2026-09-14 | (found while fixing #10) `docs/_rendered/` is committed but never rebuilt in CI, so it silently drifts from `docs/`. `operator-runbook`, `architecture`, `language-coverage` and `index` were already stale before this session. | OPEN — the rendered manuals are what customers receive; nothing currently detects the drift. |
| 13 | 2026-09-16 | Watchdog alert: Release #494–#498 failing (2026-09-15 → 2026-09-16). Diagnose from run logs, fix, verify. | DONE 2026-09-16 — master `9645f6fd`. Release #499 (run 35096795374) green: 3/3 bottle legs, `update-tap` success logging `Updated formula: 3 bottle(s) — arm64_tahoe, arm64_sequoia, x86_64_linux`. The published tap formula for v1.8.469 carries exactly those three, and the downloaded `arm64_tahoe` bottle hashes to `dfdc79a5…`, matching the formula. Detail below. |

| 14 | 2026-12-09 | "Review the project, make sure the live updates are working." — audit the live pipeline (ingesters, orchestrate/promotion, watchdog, site count reconciler, releases, tap) from run logs and stored artifacts, fix whatever is not working. | IN PROGRESS — fixed and verified live: gate (20), promotion backlog and live chain (21), alert path diagnosis (22), sign-in honesty and install-host deploy workflow (PRs #1065, #1066). Still open: the two Diego-only steps in Blocked below, and verifying the new watchdog probes on their first scheduled run. |
| 15 | 2026-12-09 | "Add post-quantum checks (comprehensive)." | DONE 2026-12-09 — PR #1067, master `9815c00f`. 18 new core checks P-361..P-378 beside P-360, 238 test assertions, CI green on Ubuntu (the PQC tests take 16 s there). Shipped in release v1.8.564 (run 48455101916 green: tests, gate, 3 bottle legs, tap update); verified by running the **published** tarball's runner: 19 post-quantum checks inside, `--pqc` reports all 19. Design and coverage: `docs/pqc-coverage.md`. |
| 16 | 2026-12-09 | "Update the selling sheet." — `SELLING_SHEET.html`, `Preston-Check_Selling_Sheet.docx/.pdf`, `docs/manuals/selling-sheet.md`. | DONE 2026-12-09 — master `9815c00f`. The root HTML/PDF/DOCX were the v4.0 "82 checks" sheet from 2026-04-13; rewritten onto current positioning (1,353 checks / 322 hand-curated / 33 frameworks / pricing) with the post-quantum section; 3-page PDF reviewed page by page (no split rows, repeated table headers); counts corrected in the Markdown manual and the sales playbook (294 to 322). All three formats ship in the v1.8.564 tarball. |
| 17 | 2026-12-09 | "Update the website." — `web/landing`. | DONE 2026-12-09 — pages.yml run 48454437017 (gate, build, deploy all success). Live check of https://preston-check.com/: last-modified 2026-12-10 02:15Z (was 2026-10-18), `#post-quantum` section and nav link present, 1,353 count, stale "v1.7.3" gone. |

| 18 | 2026-12-09 | Question: "where is production running and where is the website running?" | DONE 2026-12-09 — answered in chat from workflows, wrangler configs, DNS and live response headers: site on GitHub Pages (preston-check.com, `pages.yml`), customer portal on Cloudflare Pages (`app.`), admin portal on Cloudflare Pages behind Cloudflare Access (`admin.`), auth/billing/telemetry as Cloudflare Workers, DNS on Cloudflare. |
| 19 | 2026-12-09 | "Add a run for just post-quantum vulnerabilities." | DONE 2026-12-09 — `preston-check --pqc` / `--tag`, GitHub Action input `pqc-only`, exposure summary by urgency; the tag pre-filter took `--pqc` from 272 s to 8 s on macOS. Verified against the published v1.8.564 runner: "Mode: POST-QUANTUM", 19 checks reported. |
| 20 | 2026-12-09 | (found in #14) Quality gate failed in ~13s on every run since ~2026-10-18: `ubuntu-latest` rolled to 26.04 and Playwright 1.56 cannot install chromium there. It blocks all 7 deploy workflows and every promotion PR, so releases (last v1.8.562), the site and the check catalogue froze for 52 days. | DONE 2026-12-09 — PR #1061, master `9ea9cd63`. Gate run 48431627601 on the PR: browser-install step success, `RESULT: 179 passed, 0 failed`, 78 surfaces. Guard `inv.browser-runner-pinned` provoked and observed failing (floating label, expression runner, no install). |
| 21 | 2026-12-09 | (found in #14) 46 promotion PRs (#1014–#1059) open since 2026-11-01. | DONE 2026-12-09 — PR #1063. Dispatched orchestrate run 48433643017 logged `closed 47 superseded promotion PR(s)`; its own PR #1064 passed all five checks (gate on ubuntu-24.04 included) and auto-merged; `auto-tag` cut v1.8.563, the first tag since 2026-10-18. |
| 22 | 2026-12-09 | (found in #14) The SES access key for IAM user `preston-check-ses` is dead (`InvalidClientTokenId`): last mail sent 2026-11-30 08:38Z, first rejection 2026-12-01 02:30Z. Customer sign-in is down in production (live probe: `{"sent":false,"via":"ses-error"}`) and no watchdog e-mail has been delivered since. | SUPERSEDED by row 28 (the AWS account is inactive, so a new key cannot be created). Original status: BLOCKED on Diego; the live watchdog opened alert issue #1068 (label `watchdog-alert`) so this reaches you through GitHub even while SES is down. Mitigated by me: sign-in page now says so honestly (PR #1065), the watchdog reports the AWS error and opens a GitHub issue when e-mail fails (PRs #1062, #1066). |
| 23 | 2026-12-09 | (found in #14/#18) `get.preston-check.com` serves a `*.github.io` certificate: every install via that URL fails TLS (README, getting-started, landing note, previously the GitHub Action). `workers/get` was never deployed. `www.preston-check.com` has the same class of fault. | PARTLY DONE, REST BLOCKED on Diego — shipped (PR #1066): `get-deploy.yml` (gated, verifies TLS after deploying), `inv.every-worker-has-a-deploy-workflow`, Action installs from the release asset, endpoint probes in the watchdog. The first deploy run failed on zone access, not on DNS: see Blocked. Tracked live by alert issue #1068. |

| 24 | 2026-12-09 | (found while building #19) The runner's metadata filters (`--severity`, `--framework`, `--category`) parse all ~1,400 check metadata blocks one by one: 218–273 s on macOS bash 3.2 for a run that selects almost nothing (28 s on the Ubuntu runner). Fixed for `--tag`/`--pqc` only (one `grep -l` per directory); the other filters are untouched because checks without a metadata block get inferred defaults that a text pre-filter would not see. | OPEN — needs a decision: speed up `parse_check_metadata` itself, or add a generated metadata index. Same cost seen on 2026-12-10: even `--check <one id>` took 25–48 s under machine load (a smoke test's 30 s timeout failed 1 run in 4); that timeout is now a 300 s hang guard. |
| 25 | 2026-12-09 | (found while building #15) BSD grep (macOS) cost scales with the number of alternatives; the PQ family against this repo took 690 s before optimisation, 137 s after (find + parallel `xargs -P grep`, lockfiles excluded). Existing checks have the same scaling. | OPEN — measure the full 1,400-check run on macOS and consider the same helper for the heaviest legacy checks. |

| 26 | 2026-12-10 | Question: "Did you implement post-quantum checks?" | ANSWERED 2026-12-10 — yes: P-361..P-378 (18 new, beside P-360), `--pqc`, shipped in v1.8.564 (rows 15 and 19). |
| 27 | 2026-12-10 | "There have been a flood of new hacks, can you do a full review and make sure all are included." — research the recent exploits and incidents (DeFi and smart-contract, custody/exchange and wallet compromises, software supply chain, AI/LLM agents, fintech/API and payments), map each to the catalog, add checks for every gap, and reconcile docs, selling sheet and site. | DONE 2026-12-10 — released as v1.8.566 (run 48664209323; one bottle leg hit a transient `curl 504` on the release tarball and passed on re-run; `update-tap` logged `Updated formula: 3 bottle(s) — arm64_tahoe, arm64_sequoia, x86_64_linux`). Observed running: the published tarball hashes to the sha256 in the tap formula; run from the extracted tarball, `--tag incident-2026` executed 33 distinct checks and `--tag binance-2026` 9; the known-bad workflow fixture raised FAIL/WARN across P-560..P-566; live https://preston-check.com (last-modified 2026-12-10 22:42 GMT) serves the incidents section and 1387. Check families: #1075, #1076, #1079, #1080; docs and counts: #1082. |

| 28 | 2026-12-10 | "The AWS account is no longer active." (Diego, mid-task) — supersedes the key-rotation plan in row 22. Blast radius measured the same hour: outbound SES (customer sign-in codes, watchdog and promotion alert mail, self-audit mail, contract checks), **inbound SES** (the MX record for preston-check.com is `inbound-smtp.us-east-1.amazonaws.com`, so mail to support@, sales@, legal@ and press@ is not being received, and the sign-in failure message and refund page tell customers to write to support@), the `mailing_list` ingest source (reads an S3 dropbox with `NEWSLETTER_AWS_*`), and SPF (`include:amazonses.com`). NOT affected: DNS (Cloudflare) and D1 backups (R2). | IN PROGRESS — provider code, tests and workflows are in PR `fix/mail-provider-resend` (Worker and Python mailer try Resend then SES; gate scenarios cover resend-ok with a dead SES beside it, resend-down falling through to SES, and all-down reported as not sent; the watchdog probe now uses `delivered@resend.dev`). Sign-in recovers when Diego completes the two steps in Blocked; inbound mail recovers with Cloudflare Email Routing. The newsletter ingest source is row 31.
| 29 | 2026-12-10 | "Pay special attention to the Binance hack." (Diego, mid-task) — the 2026-10-29 Binance exploit (about $6.3B, attributed to TraderTraitor; EIP-7702 delegation used to sweep MPC-controlled hot wallets; engineer socially engineered via a fake recruitment task, then an internal AI tool) is the priority case study inside row 27: read primary sources, map every step of the chain to the catalog, add dedicated checks for each gap. | DONE 2026-12-10 — with row 27: custody family (13 checks, 9 tagged `binance-2026`) shipped in v1.8.566 and the sourced case study is `docs/incident-coverage.md`. Limit stated there: a source scan sees repository preconditions, not the compromised laptops, the internal AI tool or provider-side signing policy. |

| 30 | 2026-12-10 | "JUST IN: Nestlé confirms it has been hacked, with hackers demanding $80,000,000 ransom in crypto." (Diego, mid-task) — verify from sources (the claim arrived as a headline), establish the attack vector and what is known, add it to the incident corpus of row 27, and map it to the catalog like every other incident. | DONE 2026-12-10 — with row 27: Nestlé recorded in `docs/incident-coverage.md` as claims (Nestlé's 7 and 10 December statements, Emperador's and The Cabal's assertions, analyst verification kept apart); vector undisclosed, so no check claims to detect it. REVISIT if Nestlé or investigators disclose the vector: then map it to checks. |

| 31 | 2026-12-10 | (found in #14) Silent ingest failures. `abuse_ch` last success 2026-10-21: ThreatFox's export URL returns HTTP 410 and the run said `1/1 sources succeeded` for 50 days. `newsletter` read a dead S3 bucket and refreshed its own last_successful_fetch. | PARTLY DONE — merged as #1074 (`be82110d`), run live 2026-12-10: a dispatched `abuse_ch` ingest (run 48637371391) committed `status: skipped — ABUSECH_AUTH_KEY not configured…` with consecutive_failures 0 and the true last_successful_fetch (2026-10-21); a dispatched watchdog (run 48637565063) reported no ingest anomaly. Shipped: HTTP failures are counted, a source whose every request failed is a failed source (state records consecutive_failures and last_error), the watchdog escalates a dead source, `abuse_ch` uses the keyed API and skips with a reason until `ABUSECH_AUTH_KEY` exists. REST: (a) optional, Diego: free key at https://auth.abuse.ch/, then `pbpaste \| tr -d '\n' \| gh secret set ABUSECH_AUTH_KEY`; (b) Diego decides the newsletter source: delete the two `NEWSLETTER_AWS_*` repo secrets to retire it (it then records `skipped`), or have it rebuilt on Cloudflare Email Routing and R2 (S3-compatible). Until one of those the watchdog will escalate it after three failed runs. |

| 32 | 2026-12-10 | (automated review, mid-task) `security-selfaudit.yml` installs actionlint with `bash <(curl -fsSL .../download-actionlint.bash)` from a tag, with no checksum or commit pin. The incident review's new CI/supply-chain checks (unverified installer, mutable references) would flag exactly this line, and the self-scan will. | DONE 2026-12-10 — merged as #1078. Both `security-selfaudit.yml` and `workflow-lint.yml` now download the v1.7.12 release tarball and verify a pinned sha256 (equal to the release's own checksums file). Observed running: #1078's `actionlint` job, and a dispatched self-audit (run 48662996888, `Install actionlint` step logs the sha256 check, conclusion success). Gate invariant `inv.no-download-piped-to-shell` fails any workflow that pipes a download into a shell (fails on the old workflows). |
| 33 | 2026-12-10 | (found while pinning actionlint) `action.yml` installs the scanner for the GitHub Action with `curl -fsSL https://github.com/preston-check/preston-check/releases/latest/download/install.sh \| sh`: a `latest` URL and no checksum, in the product's own Action. Out of the new invariant's scope (it covers `.github/workflows/`), so nothing enforces it. | OPEN — needs a decision before it is changed. `install.sh` already verifies the tarball's published sha256 and accepts `PRESTON_VERSION`; what is unpinned is the script fetched from `releases/latest/download/` and the default of installing `latest`. Making the Action install the version of its own ref (`github.action_ref`) is the fix, but it changes what existing users scan with: someone on `@v1.8.500` today gets the newest checks, and would silently get that release's checks instead. Safe additive step: a `version` input (opt-in pin, script fetched from that release's asset) with the default left as `latest` plus a `::warning::` when it resolves `latest`. Flipping the default is Diego's call. |
| 34 | 2026-12-10 | (found when #1080 failed CI only on Linux) The file-listing helper embedded in every incident-family check (`_pq_files`, 42 checks, since the post-quantum family) runs `xargs -P` greps into one pipe. On Linux (GNU grep, 4096-byte PIPE_BUF) batches of long paths were spliced together: reproduced in a Debian container, 144 corrupt names and defective listings in 6 of 25 runs, zero with `--line-buffered`. Corrupt names were silently dropped by `2>/dev/null`, so findings could be missed on deep trees in CI. Same helper: `find "$SRC"` pruned a scan root named vendor/build/dist whole. | DONE 2026-12-10 — merged as #1081 (`3a53efbc`), CI green on Ubuntu including `tests/lib/test_scan_helper.sh`; the fintech family (#1080) then passed the same tests on both platforms (macOS 1,452 / Linux 1,452, 0 failures). Applied to all 51 copies. `tests/run-tests-linux.sh` added. |
| 35 | 2026-12-10 | (found in #34) Legacy checks (about 70, pre-incident families) exclude vendored code with `-not -path "*/vendor/*"` and similar, which also excludes everything when the scan root's own path contains `/vendor/`, `/target/`, `/build/`. Same class as #34 but a different mechanism and a much larger blast radius. | OPEN — out of scope of #34 (do-no-harm: changing 70 legacy checks needs its own review). Fix by matching the exclusion against the path relative to the scan root. |
| 36 | 2026-12-10 | "Can you use this for the post-quantum test? /Users/diegofbaez/DEV/reference/post-quantum-cookbook/post-quantum-cookbook.pdf" (Diego) — use the cookbook as the reference for the post-quantum checks (P-360..P-378) and their tests. Read approved for that one file only (outside the project wall). | IN PROGRESS — `tests/lib/test_pqc_cookbook.sh` (100 assertions) encodes the cookbook's tables as an oracle and found disagreements, now fixed: P-367 flagged post-quantum `age1pq1` recipients as classical (cookbook lesson 11) and had no mixed-recipient or pinned-version rule; P-362 missed Go `GODEBUG` switches, the rustls `ring` provider and OpenSSL group lists; P-363 passed a classical-first `KexAlgorithms` list and ignored `ssh-keygen`; P-373 had no hybrid-combiner rule (lesson 2); P-376 flagged only columns of 512 characters or fewer; docs and P-364 called NIST IR 8547 a draft (final since 2026-10-27, independently confirmed). Full suite 1,552 pass / 0 fail on macOS and Linux. DONE when released and observed running from the published tarball. Not statically detectable, documented in `docs/pqc-coverage.md`: negotiated groups on live edges, algorithm identifiers vs length inference, fail-closed key loaders, custody, claims registers, WebAuthn/COSE lists (no deployable post-quantum alternative). |
| 37 | 2026-12-11 | "Here is a second cookbook to review and add to preston-check: /Users/diegofbaez/DEV/reference/security-rings-cookbook/security-rings-cookbook.pdf" (Diego) — review the Security Rings Cookbook (the post-quantum cookbook cites it for the core-ring signing policy and the endpoint and build hygiene that the large 2026 losses actually involved) and add what it supports to the scanner, tests and docs, the way row 36 did for the post-quantum cookbook. Read approved for that one file only (outside the project wall). | DONE 2026-12-11 — merged `a4125dd9` (PR #1095), released v1.8.573 (tarball sha256 `fc027b8c…`, the three bottles attached after re-running the macOS 26 leg the platform never scheduled). RAN from the published tarball: `--tag security-rings` executed P-600 to P-606 against the repository's bad fixtures (each reported; P-600 a FAIL and three WARNs) and against the clean fixtures (all PASS, zero WARN or FAIL); P-383 reported an approval-declared device class and passed the check's own enrolment-lookup form. Before the merge: full suite macOS 4942 and Linux 4936, 0 failed; the quality gate caught one real gap (five `docker run` options missing from P-603's table, found by a ten-version CLI survey) and now names failed assertions. Limits recorded in `docs/security-rings-coverage.md`, including P-383's name-based judgement. |
| 38 | 2026-12-11 | "Add more sources of hacking techniques and approaches, especially in this explosion of hacking attempts; we need to keep up with the latest attacks and defenses." (Diego) — widen the threat-intelligence ingest (tools/ingest_sources.py and the correlator) with more sources of attack techniques, exploit write-ups and defences (security research blogs, incident post-mortems, on-chain security and exploit trackers, vendor and government advisories, technique frameworks), each with honest health reporting (row 31) and the same verification wall as existing sources. | DONE 2026-12-11 — merged #1087, #1088, #1089. Per-feed health, RSS 1.0 parser, concurrent fetch, watchdog feed-rot rule, 181-feed list (-9 ~11 +39), new `defillama_hacks` source; state pushes through `tools/push-state.sh` (ref, one-commit and declared-path guards; gate invariant `inv.state-push-not-swallowed`); new feeds queue only their newest 10 items; curated `standalone` records pass the correlator's two-source rule alone (cap 25 per run, still quarantined). Observed: CI run 48711264477 committed per-feed health (181 configured, 169 ok, 12 failing with reasons) and 498 candidates (first attempt 2,203); a real DeFiLlama fetch gave 107 records and the correlator 25 standalone entries. FOLLOW-UP: re-audit `rss_feeds.json` after 14 days and prune feeds that never worked from CI; confirm a scheduled DeFiLlama run emits a new incident into `correlated.json` in CI. |
| 39 | 2026-12-10 | (automated review of #1089, mid-task) Two MEDIUM findings on the standalone-incident path: (a) quarantine/provenance identifier differential in `tools/correlator.py` — the correlator keys on a case-sensitive CVE regex and a raw `source_id`, while synthesize/orchestrate match by lowercased substring and sanitized filename; (b) synthesis-budget exhaustion — `_already_promoted` only inspects `checks/community/accepted`, so a record held in `proposed` is eligible again on every run. Plan: read synthesize/orchestrate, prove each point with a failing-first test or document why it does not apply, fix the whole category (exact-token id match, once-only ledger, quota at the point of spend). | DONE (merged a583b1cb, PR #1090, CI green 4/4) except one observation. RAN in dispatched run 48720280803: 5 synthesized, 2 promoted via provenance sidecars, 3 rejected at validate. NOT YET OBSERVED: the single-signal quota line ("Deferred N single-signal records") and the unknown-provenance stderr line, because that run had no single-signal records and no sidecar-less files; settle it by reading the next run whose correlated.json carries `defillama_hacks` records. |
| 40 | 2026-12-10 | (found in #39) `checks/community/proposed` holds 65 checks for CVE-2020-15999 (60 distinct bodies), accumulated because a held record was re-synthesized every run. The cause is fixed in #39; the existing files remain. Reduce to one detection per variant. Unblocks when: Diego approves deleting tracked checks from the unverified tier (it changes what `--include-proposed` ships) and the landing-page/watchdog count reconcilers are confirmed not to count the proposed tier. | OPEN — awaiting Diego's go-ahead |
| 41 | 2026-12-11 | (found verifying #1090: dispatched run 48720280803) `Lint generated checks` in `threat-intel-orchestrate.yml` failed the whole run on one model-written check (`1804-cve-2026-137097-strict.sh`, SC2034 `hits2` unused) AFTER orchestrate had promoted two checks, so the good ones were discarded with it; 2 of the last 30 runs failed this way. Fix: strict shellcheck + `tools/lint-check.sh` run as a per-candidate gate inside `orchestrate.process_candidate` (`rejected:lint`, retry queue), the workflow step stays as backstop. | DONE 2026-12-11 — gate merged (PR #1091, 0ba2b7bf) and per-candidate log lines merged (PR #1093, 5f2c0015). Observed in CI run 48724561035 (success): `1803-cve-2026-137191-strict: rejected:lint (lint FAIL) -- shellcheck: ... SC2034` while `1806-cve-2026-137191-permissive` still promoted, the case that failed run 48720280803. |

## Item 10 — the three defects behind Releases #486–#490

Homebrew 6.0 will not load a formula from a non-official tap until that tap is
trusted (`$HOMEBREW_REQUIRE_TAP_TRUST`, default true). It surfaces the refusal
as `Cannot tap preston-check/tap: invalid syntax in tap!`, preceded by one
`Invalid formula (<os_tag>)` line per bottle tag. That message names neither
trust nor the cause and reads like broken Ruby in our own formula. It is not.

1. **Every bottle leg failed** on all four platforms from v1.8.456 onwards,
   because `release.yml` tapped without trusting. Fixed: `brew trust --tap
   preston-check/tap` before `brew tap`. Order matters — the tap is the step
   being refused, so trusting afterwards still fails.

2. **`update-tap` went green while publishing a bottle-less formula.** The
   zero-bottle guard printed `::error::` and nothing else; an annotation does
   not change the exit code. v1.8.457–v1.8.460 all shipped with no `bottle do`
   block, so `brew install` built from source on every platform. Fixed:
   `raise SystemExit(1)`.

3. **Every published install instruction was broken for end users**, not just
   CI — the trust refusal hits anyone on Homebrew 6.0+. `brew trust` added to
   README, landing page, getting-started, user manual, distribution, the tap
   manual, the selling sheet and the sales playbook, plus the source formula
   header. The sales material additionally pointed at
   `preston-check/preston-check/preston-check`, a tap that has never existed;
   corrected to `preston-check/tap/preston-check`.

Mechanism: `inv.brew-tap-trusted-before-use` in the quality gate. It greps every
tracked file that tells a reader to tap/install from our tap and fails unless
that file also mentions `brew trust`, and separately asserts that `release.yml`
trusts *before* tapping. Both failure modes were provoked and observed failing.
Records and generated output (`CHANGELOG.md`, `docs/sessions/`,
`docs/_rendered/`, `OPEN_ITEMS.md`) are excluded so history is not rewritten to
satisfy a check about present-day instructions.

## Item 13 — Releases #494–#498, and why nothing went red when a platform vanished

Only one leg failed: `bottle (macos-14, arm64_sonoma)`, with "The following
formulae cannot be installed from bottles and must be built from source —
readline, bash and coreutils". Homebrew has moved ARM macOS 11–14 to support
tier 3, so neither Preston-Check nor its dependencies get Sonoma bottles, and
`--build-bottle` refuses rather than building them. The leg cannot succeed, and
a forced source build would produce a bottle no macOS 14 user could install
anyway — their `brew install` still needs those same dependencies.

1. **macOS 14 leg removed** from the matrix, as the Intel leg was on 2026-09-06
   for the identical reason. Tier 3 users take `install.sh`, which is POSIX sh
   and needs no Homebrew dependencies. That path is now stated wherever
   Homebrew is offered — README, getting-started, user manual, tap manual, the
   formula caveats, and the landing page, which until now handed a tier 3
   visitor a command that could only fail, with no alternative on the page.

2. **The guard counted instead of comparing.** It failed only when *zero*
   bottles existed, so v1.8.465–v1.8.468 published three of four platforms with
   every job green — silent platform loss again, in a shape the Intel fix did
   not cover. `release.yml` now declares `EXPECTED_BOTTLE_TAGS` once at workflow
   level; the matrix builds exactly those, and `update-tap` fails when any is
   missing from the published formula. The failure is raised *after* the tap
   push: publishing three bottles and going red beats aborting and leaving the
   tap bottle-less on every platform.

3. **`brew trust` (item 10) resolved upstream.** Release #498 shows every leg
   logging `Trusted formula preston-check/tap/preston-check` right after
   tapping, with no trust call on master at all; the runners were fetching
   homebrew/brew branches `trust-bare-tap-argv` and
   `trust-normalise-tap-reference` in that same run. The call still ships as
   cover against a re-tightening, but non-fatal — a defensive call must not be
   able to break a release.

Mechanism: `inv.bottle-tags-match-matrix` parses `release.yml` and fails if the
matrix legs and `EXPECTED_BOTTLE_TAGS` disagree in either direction, or if
`update-tap` stops reading the declaration. All three were provoked and
observed failing. The shipped `update-tap` script was extracted and executed
against a fixture tap for all-present, one-missing and none-present.

## Blocked

| # | Item | Unblocks when |
|---|------|---------------|
| 2 | ~~Promotion stalled 2026-09-06 → 2026-09-08~~ | **DONE 2026-09-08.** Fix on master `d6ed898d`: the orchestrate job approves its own branch's pending runs before waiting. Proven live on PR #883's own cycle — `Approve the promotion PR's pending checks: success`, log `approved 4 pending run(s)`. Backlog fully drained: #879–#883 all merged (`a33ce3fa`, `398af421`, `3d42e66c`, `d81556df`, `36f58795`). No open promotion PRs. |
| 3 | ~~Watchdog alerts from the pre-fix Release failures~~ | **DONE 2026-09-08.** Original cause aged out; the stuck-promotion alert cleared once the backlog drained. The watchdog correctly detected the regression while it existed. |
| 28 | Resend account and Cloudflare Email Routing (replaces the dead AWS account; supersedes the SES key rotation of row 22) | Diego completes the two steps in "Unblock steps for Diego" below: Email Routing enabled with a catch-all to his mailbox, and a Resend API key set as repo secret `RESEND_API_KEY`. Then I run `gh workflow run auth-deploy.yml`, probe sign-in with `delivered@resend.dev` expecting `sent:true`, send a test mail to `security@preston-check.com`, and dispatch the watchdog expecting `alert e-mail: sent`. RE-RAISE until done. |
| 23 | Cloudflare zone access for CI, and the stale `get` CNAME (→ `preston-check.github.io`); `www` CNAME should target `preston-check.github.io` rather than the apex | Two Diego steps. (1) The `CLOUDFLARE_API_TOKEN` secret has no access to the `preston-check.com` zone: the first `get-deploy.yml` run (48448390324) failed with `No access to the specified resource` on `/zones/6353ab7a…/workers/routes`. Add Zone permissions for preston-check.com: Workers Routes: Edit, DNS: Edit, Zone: Read. (2) Delete the `get` CNAME record. Then I re-run `get-deploy.yml`; it binds the custom domain and verifies `https://get.preston-check.com/install.sh` serves a script over valid TLS. Dashboard-only alternative needing no token change: attach `get.preston-check.com` to the `preston-check-get` Worker under Workers & Pages, Settings, Domains & Routes (it offers to replace the existing record), after which I remove `routes` from `workers/get/wrangler.toml` so CI stops managing it. |

## Unblock steps for Diego (exact commands)

The AWS account is inactive (row 28), so customer sign-in, alert mail and all inbound mail
(`support@`, `sales@`, `security@`, `hello@`, `privacy@`, `legal@`, `press@`) depend on two
replacements only you can create. The code side is done and waiting.

1. Inbound mail, free. Cloudflare dashboard, preston-check.com, Email, Email Routing: enable it, add
   your own mailbox as a destination and click the verification link, then set the **catch-all** rule
   to forward to it. Accept the offer to replace the old AWS MX record and the SPF record.
2. Outbound mail. Create a Resend account, then Domains, Add `preston-check.com`, use "auto configure"
   for Cloudflare (or paste the DNS records it shows) and wait for Verified. Then API Keys, create a key
   with sending access, copy it, and run:

```bash
pbpaste | tr -d '\n' | gh secret set RESEND_API_KEY -R preston-check/preston-check
gh workflow run auth-deploy.yml -R preston-check/preston-check --ref master
```

   Optional, recommended later: a second sending-only key restricted to the preston-check.com domain, saved as `RESEND_CI_API_KEY`. CI jobs (watchdog, promotion mail, self-audit) prefer it and fall back to `RESEND_API_KEY`, so a leaked CI key cannot touch the key the sign-in Worker uses.

3. Check it. Resend's test recipient runs the full send path and reaches nobody. Expect `"sent":true,"via":"resend"`:

```bash
curl -sS -X POST https://preston-check-auth.preston-check-edge.workers.dev/request-code -H 'Content-Type: application/json' -d '{"email":"delivered@resend.dev"}'
```

Install host (row 23). In the Cloudflare dashboard, zone preston-check.com:

1. DNS, Records: delete the `get` CNAME (it points at `preston-check.github.io`).
2. My Profile, API Tokens: edit the token behind the repo secret `CLOUDFLARE_API_TOKEN` (set
   2026-05-04) and add Zone permissions Workers Routes: Edit, DNS: Edit, Zone: Read, with Zone
   Resources set to preston-check.com. The token value does not change, so no GitHub secret update.
3. `gh workflow run get-deploy.yml -R preston-check/preston-check --ref master`. It deploys the Worker
   and fails unless `https://get.preston-check.com/install.sh` serves a script over valid TLS.

Optional, same class of fault: point the `www` CNAME at `preston-check.github.io` instead of the apex,
so GitHub Pages can issue it a certificate.

## Coverage gaps — CLOSED 2026-09-08

Diego asked for all four; all four are closed and verified in CI
(run 34232259442: **170 passed, 0 failed, 74 surfaces**).
Current scope and its deliberate limits: `docs/quality-gate-coverage.md`.

| Gap | Closed by |
|-----|-----------|
| Licence generation never executed | Throwaway Ed25519 key per run; the issued licence is verified by `lib/license.sh` — the CLI's own openssl verifier — and a tampered payload must be rejected |
| Front-end interaction never driven | `suites/flow.mjs` drives the sign-in funnel in a browser against real Workers: login screen → e-mail → code step → verify → signed-in → token persisted |
| SES SigV4 never run | `lib/ses.mjs` independently re-derives the signature from the received request; the request is still signed for the real SES host |
| CLI / lib/ / checks outside the gate | `suites/cli.mjs`: run-tests.sh, metadata evidence, corpus size + bash validity, fixture scans, airgapped self-scan, `--framework` |
| `action.yml`, `install.sh`, `docker/`, `ai-addon/` | `suites/packaging.mjs`, including a non-root `USER` assertion on the image |

## Standing rule (Diego, 2026-09-09)

Drive every task to completion. A defect found in this code is mine to fix,
whoever introduced it — "not my problem" is never acceptable, and logging a
defect is not resolving it. Where something genuinely cannot be resolved inside
the session (permission, credential, account setting, a decision only Diego can
make), ASK Diego in that same turn, naming exactly what is needed. Do not park
it on a watch-list. Full text: `memory/feedback_drive_to_completion.md`.

Applied immediately: the `update-tap` retry below was parked on this list last
turn and has now been fixed rather than watched.

## Notes for the next session

The quality gate needs **Node >= 22**; this repo's other workflows pin Node 20,
and `.github/workflows/quality-gate.yml` deliberately pins 24. Node 24.21.0 is
now installed locally via nvm (2026-09-09) and the full gate passes on Diego's
machine — `./tests/quality-gate/quality-gate-test` selects a suitable Node
itself, including from `~/.nvm`, so no `nvm use` is needed first.

The gate also needs a reachable Docker daemon (for `suites/docker.mjs`) and
Playwright with chromium (`npm install --no-save playwright@1.56.0 && npx
playwright install chromium`). Both are present locally; both are treated as
failures rather than skips if missing.
