---
title: "Preston-Check — Operator Runbook"
subtitle: "Deployed URLs, resource IDs, deploy procedures, emergency response"
author: "Preston-Check Maintainers"
date: "2026-05-06"
audience: "operators only"
---

# Operator Runbook

The single-page reference for everything deployed. Bookmark this file
and the page-rendered version at `https://admin.preston-check.com/`
(once admin portal includes it).

This file is intentionally in the public repo because it contains zero
credentials — only public URLs, non-sensitive resource identifiers,
and procedures. The actual secrets (Cloudflare API token, license
signing private key) live only in repo secrets and the operator's
hardware-bound machine.

## Production URLs

| Surface | URL | Hosted on | Auth |
|---|---|---|---|
| Public landing | `https://preston-check.com/` | GitHub Pages (custom domain via Route 53 A records) | none |
| Legal pages | `https://preston-check.com/{terms,privacy,refund}.html` | GitHub Pages | none |
| GitHub Pages mirror | `https://preston-check.github.io/preston-check/` | GitHub Pages (default subdomain) | none |
| Customer portal | `https://app.preston-check.com/` | Cloudflare Pages (`preston-check-customer` project) | magic-link via auth Worker |
| Admin portal | `https://admin.preston-check.com/` | Cloudflare Pages (`preston-check-admin` project) | Cloudflare Access — operator email + 6-digit PIN |
| Auth Worker | `https://preston-check-auth.preston-check-edge.workers.dev/` | Cloudflare Workers | per-endpoint (POST `/request-code`, `/verify-code`, GET `/me`, POST `/logout`) |
| Billing Worker | `https://preston-check-billing.preston-check-edge.workers.dev/` | Cloudflare Workers | per-endpoint (POST `/checkout`, `/webhook`, `/billing-portal`, `/license`) |
| Telemetry Worker | `https://preston-check-telemetry.preston-check-edge.workers.dev/` | Cloudflare Workers | none (public POST endpoint by design) |

`*.pages.dev` mirrors (also serve, but use the custom domains in production):
- `https://preston-check-admin.pages.dev/`
- `https://preston-check-customer.pages.dev/`

## Cloudflare resources

| Resource | Type | ID / Name | Notes |
|---|---|---|---|
| Pages project | Customer portal | `preston-check-customer` | Auto-deploys from `web/customer/` on each master push |
| Pages project | Admin portal | `preston-check-admin` | Auto-deploys from `web/admin/` |
| Workers script | Auth | `preston-check-auth` | Magic-link authentication; deploys from `workers/auth/` |
| Workers script | Billing | `preston-check-billing` | Stripe Checkout + webhook + portal + license issuance; deploys from `workers/billing/` |
| Workers script | Telemetry collector | `preston-check-telemetry` | Standalone Worker; deploys from `workers/telemetry/` |
| D1 database | Auth | `preston-check-auth` (`fb99b043-dd02-4a84-b264-07ae4aa766d1`) | accounts + sessions tables. Schema in `workers/auth/schema.sql`. |
| D1 database | Billing | `preston-check-billing` (`abeeb20d-935f-4551-8d2e-a8eaecee8c0b`) | customers + subscriptions + invoices + webhook_events. Schema in `workers/billing/schema.sql`. |
| D1 database | Telemetry storage | `preston-check-telemetry` (`e206e1e4-1c78-4a5e-a983-bc47104d1b3c`) | ENAM region. Schema in `workers/telemetry/schema.sql`. |
| KV namespace | Auth codes | `CODES` (`29537c75a6424519b1ccfe748aae7fd9`) | 6-digit sign-in codes (10-min TTL) + per-email rate limits |
| KV namespace | Billing nonces | `STATE` | Short-lived idempotency keys + per-email checkout rate limits |
| KV namespace | Telemetry aggregations | `AGGREGATE` (`330983ec5b464dab8ae2f338d40512f5`) | Used by Worker + Pages Function |
| R2 bucket | D1 backup target | `preston-check-d1-backups` | Created on first nightly run; nightly auth + billing dumps under `auth/` and `billing/` prefixes |
| Workers subdomain | Account | `preston-check-edge.workers.dev` | Renamed from default to be anonymity-clean |
| Access app | Operator gate | "Preston-Check Admin" → `admin.preston-check.com` | One-time PIN to operator email; 24h sessions |
| Pages bindings | DB + AGGREGATE + env | On customer-portal project (production env) | Set via Cloudflare API; visible in dashboard → Pages → preston-check-customer → Settings → Functions |

## DNS records

DNS for `preston-check.com` is served by **Cloudflare** (the NS records are `*.ns.cloudflare.com`); the Route 53 hosted zone this section used to describe is no longer authoritative.

**Status 2026-12-10: the AWS account (356697059290) is inactive.** The MX, SPF and DKIM rows below that point at SES describe the old setup and no longer work: inbound mail is not being received until the MX records are moved (see "E-mail since December 2026" below).

| Record | Type | Value | TTL | Purpose |
|---|---|---|---|---|
| `preston-check.com.` | A (×4) | `185.199.108–111.153` | default | GitHub Pages apex |
| `admin.preston-check.com.` | CNAME | `preston-check-admin.pages.dev` | 300 | Admin portal |
| `app.preston-check.com.` | CNAME | `preston-check-customer.pages.dev` | 300 | Customer portal |
| `preston-check.com.` | MX | `10 inbound-smtp.us-east-1.amazonaws.com.` | 300 | **Dead since the AWS account went inactive.** Replace with Cloudflare Email Routing |
| `preston-check.com.` | TXT | `v=spf1 include:amazonses.com -all` | 300 | SPF for SES. Replace with the record Cloudflare Email Routing gives (only one SPF record is allowed per name) |
| `_dmarc.preston-check.com.` | TXT | `v=DMARC1; p=none; rua=mailto:postmaster@preston-check.com` | 300 | DMARC reporting |
| `*._domainkey.preston-check.com.` | CNAME (×3) | (DKIM tokens issued by SES) | 300 | SES DKIM. Dead. Resend adds its own `resend._domainkey` record when the domain is verified |

## GitHub repository

| | Value |
|---|---|
| Org / repo | `preston-check/preston-check` |
| Default branch | `master` |
| Visibility | Public (since 2026-05-04) |
| Latest tag | `v1.7.10` |
| License | Apache 2.0 |
| Homebrew tap | `preston-check/homebrew-tap` (separate repo) |
| GitHub Action | `preston-check/scan-action` (separate repo, still a placeholder — not yet referenced by any active workflow; reserved for the eventual published action) |
| Container registry | GitHub Container Registry (`ghcr.io/preston-check/preston-check`) — replaced Docker Hub on 2026-05-04 |

## Repository secrets

Set under repo Settings → Secrets and variables → Actions. Never logged, never echoed in workflow output. Always pipe values via `printf '%s'`, never `echo` (echo adds a trailing newline that breaks SigV4 / token validation).

| Secret | Used by | Notes |
|---|---|---|
| `CLOUDFLARE_API_TOKEN` | all CF deploy workflows | Scoped to Cloudflare Pages + Workers + KV + D1 + R2; rotate via dashboard → My Profile → API Tokens → Roll |
| `CLOUDFLARE_ACCOUNT_ID` | all CF deploy workflows | Not a credential — Cloudflare account identifier |
| `RESEND_API_KEY` | auth-deploy.yml, pipeline-watchdog, threat-intel-orchestrate, security-selfaudit, notify-self-test, contract-checks | Primary e-mail provider. Pushed into the auth Worker as a runtime secret and used by `tools/notify_promotion.py` for alerts. Create in the Resend dashboard (sending access); set with `pbpaste \| tr -d '\n' \| gh secret set RESEND_API_KEY -R preston-check/preston-check` |
| `SES_AWS_ACCESS_KEY_ID` | auth-deploy.yml | **Legacy.** The AWS account is inactive, so this key is dead. Harmless: a failing provider falls through to the next. Delete once nothing references it |
| `SES_AWS_SECRET_ACCESS_KEY` | auth-deploy.yml | Companion to above |
| `HOMEBREW_TAP_TOKEN` | release.yml (homebrew job) | Optional — if absent, formula is bumped manually. PAT with write access to `preston-check/homebrew-tap` |

## Worker secrets (set via `wrangler secret put`)

These live inside Cloudflare and never appear in the repo or in GH Actions logs. Inspect with `wrangler secret list --name <worker>`.

| Worker | Secret | Purpose |
|---|---|---|
| `preston-check-auth` | `SES_AWS_ACCESS_KEY_ID`, `SES_AWS_SECRET_ACCESS_KEY` | SES SigV4 sending. Synced from GH secrets on each auth deploy. |
| `preston-check-auth` | `RESEND_API_KEY` | Primary e-mail provider. Providers are tried in order (Resend, then SES) until one delivers. |
| `preston-check-auth` | `SESSION_SECRET` (optional) | Salt for `ip_hash` column. Defaults to empty if unset. |
| `preston-check-billing` | `STRIPE_SECRET_KEY` | `sk_live_...` — billing API. |
| `preston-check-billing` | `STRIPE_WEBHOOK_SECRET` | `whsec_...` — verifies webhook signature. |
| `preston-check-billing` | `STRIPE_PRICE_PRO_PER_REPO`, `STRIPE_PRICE_PRO_UNLIMITED` | Stripe price IDs from the live products. |
| `preston-check-billing` | `LICENSE_SIGNING_KEY` | PEM-encoded Ed25519 private key. The corresponding public key is checked into `lib/license_saas_pubkey.pem` and the runner verifies licenses against either it or `lib/license_pubkey.pem` (operator-issued). |

## GitHub Actions workflows

| Workflow | Trigger | Purpose |
|---|---|---|
| `pages.yml` | Push to master touching `web/landing/**` | Deploys public landing (incl. legal pages) to GitHub Pages |
| `admin-pages.yml` | Push touching `web/admin/**` or shared assets | Deploys admin portal to Cloudflare Pages |
| `customer-pages.yml` | Push touching `web/customer/**` or shared assets | Deploys customer portal to Cloudflare Pages |
| `auth-deploy.yml` | Push touching `workers/auth/**` | Syncs e-mail provider secrets into the Worker, then deploys it |
| `billing-deploy.yml` | Push touching `workers/billing/**` | Deploys billing Worker |
| `telemetry-deploy.yml` | Push touching `workers/telemetry/**` | Deploys telemetry Worker |
| `d1-backup.yml` | Daily 03:00 UTC + manual dispatch | Exports auth + billing D1 to R2 bucket `preston-check-d1-backups` |
| `release.yml` | Tag push (`v*`) | Build tarball + sha256 + GitHub Release; GHCR image; Homebrew bump |
| `test.yml` | Every push + PR | Shell syntax check + smoke scans + framework filter test |
| `lint-community.yml` | PR touching `checks/community/**` | Shellcheck + lint-check.sh on community contributions |
| `threat-intel-sync.yml` | Mondays 09:00 UTC + manual dispatch | Pulls fintech-relevant CVEs from NIST NVD; opens PR with draft checks |
| `preston-check.yml` | Every push + PR to master | Self-audit: runs the in-repo `./preston-check.sh --full --airgap --ci-soft` and uploads the markdown report as an artifact. Soft mode means findings don't fail the build (yet); promote to `--ci` once the catalog is tuned for self-application. |

## Health checks

Confirms every public surface is up:

```bash
for u in \
  https://preston-check.com/ \
  https://preston-check.com/terms.html \
  https://preston-check.com/privacy.html \
  https://preston-check.com/refund.html \
  https://app.preston-check.com/ \
  https://admin.preston-check.com/; do
  printf "%-55s " "$u"
  curl -so /dev/null -w "%{http_code}\n" "$u" --max-time 6
done
```

Expected codes: `200 200 200 200 200 302` (admin → 302 because Access redirect).

End-to-end Worker probe (no payment needed):

```bash
# Auth Worker — request a code. delivered@resend.dev is Resend's test recipient:
# the full send path runs and nothing reaches a person.
curl -sS -X POST https://preston-check-auth.preston-check-edge.workers.dev/request-code \
  -H 'Content-Type: application/json' \
  -d '{"email":"delivered@resend.dev"}'    # expect: {"sent":true,"via":"resend"}

# Billing Worker — checkout returns a Stripe URL
curl -sS -X POST https://preston-check-billing.preston-check-edge.workers.dev/checkout \
  -H 'Content-Type: application/json' -H 'Origin: https://app.preston-check.com' \
  -d '{"plan":"pro_per_repo","email":"smoke@preston-check.com","org_name":"Smoke"}'
  # expect: {"url":"https://checkout.stripe.com/c/pay/cs_live_...","id":"cs_live_..."}

# Inbound mail probe: send from any outside mailbox to support@preston-check.com and
# confirm it arrives at the destination configured in Cloudflare Email Routing.
```

## E-mail since December 2026

The AWS account (356697059290) that hosted SES, the inbound S3 dropbox and the IAM user went inactive. Nothing in AWS is usable, and no procedure that starts with `aws ...` applies any more. The replacements:

| Need | Provider | Notes |
|---|---|---|
| Outbound (sign-in codes, watchdog and promotion alerts, self-audit mail) | **Resend** | Domain `preston-check.com` verified in Resend (add its DNS records in Cloudflare). Key in repo secret `RESEND_API_KEY`. The auth Worker and `tools/notify_promotion.py` try Resend first and fall back to SES only if SES credentials are configured. |
| Inbound (`support@`, `sales@`, `security@`, `hello@`, `privacy@`, `legal@`, `press@`) | **Cloudflare Email Routing** | Free. A catch-all rule forwards every address to the operator's mailbox. Enabling it replaces the old MX record. |
| Threat-intel newsletter dropbox (`NEWSLETTER_AWS_*`) | none yet | The S3 bucket is gone; the `newsletter` ingest source returns nothing until it is rebuilt on Cloudflare (R2 is S3-compatible) or retired. |

Rotating the Resend key: create a new key in the Resend dashboard, `pbpaste | tr -d '\n' | gh secret set RESEND_API_KEY -R preston-check/preston-check`, run `gh workflow run auth-deploy.yml -R preston-check/preston-check --ref master`, probe with the `delivered@resend.dev` command in the smoke tests above, then revoke the old key in the dashboard.

The sections below this one that mention SES, Route 53 or S3 are kept for the record of how the system was built.

### Historical: AWS resources (account 356697059290, region us-east-1)

The AWS account was managed under the operator's existing dev profile (`AWS_PROFILE=dev`). Resources were scoped to preston-check.com.

| Resource | Identifier | Purpose |
|---|---|---|
| SES domain identity | `preston-check.com` | Outbound + inbound. DKIM_SUCCESS, ProductionAccess enabled (85,500/day quota) |
| IAM user | `preston-check-ses` | Worker-side SES sending. Inline policy `PrestonCheckSESSendOnly` |
| S3 bucket | `preston-check-inbound-mail` | Inbound mail dropbox |
| SES rule set | `INBOUND_MAIL` | Rule `support-to-s3` |
| Route 53 hosted zone | `Z05163633TTJD7W45GALS` | Previously all DNS; DNS is now Cloudflare |

Inbound mail flow was: `support@preston-check.com` → MX → SES → receipt rule → S3 `incoming/` prefix.

## Stripe live mode

Stripe is the source of truth for billing state; D1 holds a denormalised mirror populated by the webhook handler.

| Item | Value |
|---|---|
| Mode | Live |
| API version pinned via header | `2024-04-10` (set on calls that use `coupon` parameter) |
| Webhook endpoint | `https://preston-check-billing.preston-check-edge.workers.dev/webhook` |
| Webhook events subscribed | `checkout.session.completed`, `customer.subscription.{created,updated,deleted}`, `invoice.{paid,payment_failed,finalized}` |
| Webhook payload format | snapshots (set explicitly when creating the endpoint) |
| Customer Portal | Configured; opens via `POST /billing-portal` returning a session URL |

Promo codes (live):

| Code | Discount | Use case |
|---|---|---|
| `FOUNDING100` | 100% off, first 10 redemptions | Founding-customer / smoke-test path with no card charge |
| `EARLY50` | 50% off, first 6 months | Early adopter outreach |
| `CONFERENCE` | 50% off, first 3 months | Conference / event attendees |
| `SOC2READY` | 30% off, first 12 months | SOC 2 / compliance ICP |
| `PARTNER25` | 25% off forever | Partner referral incentive |

## Deploy procedures

### Standard release flow

```bash
# 1. Bump PRESTON_VERSION in preston-check.sh
# 2. Update CHANGELOG.md
# 3. Commit
git commit -m "vX.Y.Z: ..."
# 4. Tag + push
git tag -a vX.Y.Z -m "vX.Y.Z: short summary"
git push origin master --tags
```

The `release.yml` workflow then auto-creates the GitHub Release with `install.sh` + tarball + sha256 sidecar. If `HOMEBREW_TAP_TOKEN` is set, the homebrew formula is also bumped automatically.

### Manual homebrew bump (if auto-bump unavailable)

```bash
SHA=$(curl -fsSL https://github.com/preston-check/preston-check/releases/download/vX.Y.Z/preston-check-X.Y.Z.tar.gz.sha256 | awk '{print $1}')
git -C /tmp/homebrew-tap pull
# Edit Formula/preston-check.rb: url, sha256, version
git -C /tmp/homebrew-tap commit -am "preston-check X.Y.Z"
git -C /tmp/homebrew-tap push
```

### One-off Cloudflare admin tasks

```bash
export CLOUDFLARE_API_TOKEN="..."   # from repo secrets, or operator's local
export CLOUDFLARE_ACCOUNT_ID="..."

# List all Pages projects
curl -s -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
  "https://api.cloudflare.com/client/v4/accounts/$CLOUDFLARE_ACCOUNT_ID/pages/projects" \
  | python3 -m json.tool

# Query the telemetry D1 directly
wrangler d1 execute preston-check-telemetry --remote --command "SELECT count(*) FROM scans"

# Tail the customer-portal Function logs
wrangler pages deployment tail --project-name=preston-check-customer
```

## Emergency response

### Compromised Cloudflare API token

1. `https://dash.cloudflare.com/profile/api-tokens` → click "..." next to the token → **Revoke**
2. Create a new token with the same scopes (Cloudflare Pages: Edit, Workers Scripts: Edit, Account Settings: Read, Workers KV Storage: Edit, D1: Edit)
3. `gh secret set CLOUDFLARE_API_TOKEN --repo preston-check/preston-check` → paste new value
4. Verify next deploy still succeeds (push a no-op or run `gh workflow run`)

### Compromised license signing key

There are two keypairs:

The operator-side key at `~/.preston-check/keys/private.pem` (hardware-bound) signs licenses issued out-of-band by the operator. The corresponding public half is `lib/license_pubkey.pem` checked into the repo.

The SaaS-side key is held as Worker secret `LICENSE_SIGNING_KEY` on the billing Worker and signs licenses issued automatically by the `/license` endpoint after Stripe payment. The corresponding public half is `lib/license_saas_pubkey.pem`.

If either is compromised:

1. Generate a new keypair (`openssl genpkey -algorithm ED25519 -out new_private.pem; openssl pkey -in new_private.pem -pubout -out new_public.pem`)
2. Replace the corresponding public PEM in the repo (`lib/license_pubkey.pem` for operator, `lib/license_saas_pubkey.pem` for SaaS)
3. For the SaaS key: `cat new_private.pem | wrangler secret put LICENSE_SIGNING_KEY --name preston-check-billing`
4. Re-issue every active license against the new key
5. Push a new release (any vX.Y.Z) so customers get the updated public key on their next `brew upgrade` / `git pull`
6. Old licenses no longer verify; old private key file gets deleted

### Compromised SES IAM key

Obsolete: the AWS account is inactive. For a compromised or lost e-mail credential, rotate the Resend key as described under "E-mail since December 2026".

### Customer portal compromised / data leak

Customer portal currently has no real customer data — mock skeleton only. If real data has been migrated and a leak is suspected:

1. Cloudflare dashboard → Workers & Pages → preston-check-customer → temporarily delete or pause the deployment
2. Investigate logs via Cloudflare Pages → Functions → Logs
3. Rotate any database credentials referenced in the project bindings
4. Issue customer notifications via the published security disclosure policy in `SECURITY.md`

### Lost operator access to admin portal

Cloudflare Access is the gate. If the operator's email is no longer accessible:

1. Cloudflare Zero Trust dashboard → Access → Applications → Preston-Check Admin → edit the policy
2. Change the Allow rule's email to the new operator address
3. Save — next visit to `admin.preston-check.com` prompts for the new email

If the entire Zero Trust account is locked:

1. Use the backup recovery contact email if one is configured
2. If not, follow Cloudflare's account recovery flow at `https://dash.cloudflare.com/sign-in`
3. The deploy infrastructure continues working without admin portal access (admin is only needed for operator UI; deploys go through GitHub Actions independently)

## Monitoring & observability

What's currently in place:

* **Cloudflare Workers Logs (Live Logs)** — both auth and billing Workers wrap their `fetch` handler in a global try/catch that emits structured JSON on errors. View at dashboard → Workers & Pages → Worker → Logs. Bodies and the Stripe signature header are never logged. Each 500 includes a `request_id` returned to the client for correlation.
* **`wrangler tail`** — for live tailing during incidents: `wrangler tail preston-check-auth --format pretty` (or `preston-check-billing`).
* **Cloudflare Pages dashboard** — deploy history, function logs, custom domain status. Per-project at `dash.cloudflare.com/<account>/pages/view/<project>`.
* **GitHub Actions tab** — every workflow run, with logs. `https://github.com/preston-check/preston-check/actions`
* **D1 query interface** — `wrangler d1 execute preston-check-{auth,billing,telemetry} --remote --command "..."` for ad-hoc queries.
* **D1 nightly backups** — `.sql` dumps in the Cloudflare R2 bucket `preston-check-d1-backups` at `{auth,billing}/YYYYMMDDTHHMMSSZ.sql` (see `d1-backup.yml`). Restore via `wrangler d1 execute --remote --file <dump>` after creating an empty target DB.
* **E-mail sending stats** — the Resend dashboard (delivery, bounce and complaint counters). The watchdog also probes the sign-in path every six hours.
* **Cloudflare Web Analytics** — not yet enabled; the bound projects' "Web analytics" tab in the Pages dashboard activates it.

What's not in place yet:

* Sentry / Honeycomb / Datadog — Cloudflare Workers Logs is sufficient at current volume; revisit when 500s/day exceeds what's manageable in the Live Logs view
* Public status page at `https://status.preston-check.com/`
* Daily KPI digest email
* A shared support inbox or ticketing tool (support mail now forwards to the operator's mailbox via Cloudflare Email Routing)

## Anonymity / pseudonymity notes

The current Cloudflare account is registered to the operator's pre-pseudonym email. Long-term hygiene per `docs/strategy/anonymity-and-mystique.md`:

1. Form a Wyoming LLC ("Catalog Holdings LLC" or similar)
2. Register a fresh Cloudflare account using `operator@<llc-domain>` or `preston@preston-check.com`
3. Migrate Pages projects + Worker + D1 + KV to the new account
4. Update `CLOUDFLARE_ACCOUNT_ID` repo secret with the new account's ID
5. Delete the old account once everything is verified on the new one

Until then: the workers.dev subdomain has been renamed from a personal one to `preston-check-edge.workers.dev` (anonymity-clean), and operator-facing emails are role-based (`hello@`, `security@`, `support@`, `press@`, `preston@` all forward to the operator's actual mailbox via Cloudflare Email Routing or equivalent).

## Where things live (file-system map)

```
/web/landing/    — public landing page (deploys to preston-check.com via GitHub Pages)
/web/landing/{terms,privacy,refund}.html   — legal pages, footer-linked
/web/landing/icons/    — proprietary 23-icon SVG set, shared by all surfaces
/web/landing/assets/    — logomark, wordmark, score-badge, watermark
/web/admin/      — admin portal SPA (deploys to admin.preston-check.com via Cloudflare Pages)
/web/customer/   — customer portal SPA (deploys to app.preston-check.com via Cloudflare Pages)

/workers/auth/        — magic-link auth Worker (preston-check-auth)
/workers/billing/     — Stripe Checkout + webhook + portal + license-issuance Worker (preston-check-billing)
/workers/telemetry/   — telemetry collector Worker (preston-check-telemetry)

/lib/   — runner libraries (license, telemetry, ai_analyze, ai_autofix, branding, oss_detection)
/lib/license_pubkey.pem        — operator-side public key
/lib/license_saas_pubkey.pem   — SaaS-side public key (companion to LICENSE_SIGNING_KEY Worker secret)
/checks/   — catalog (294 checks total: core + community/{verified,accepted,proposed})
/modules/smart-contract-audit/   — separate runner for deep contract audits
/tools/   — operator scripts (issue-license, setup-signing-key, sync-threat-intel, integrations, build-docs)
/.github/workflows/   — twelve CI workflows (pages, admin-pages, customer-pages, auth-deploy, billing-deploy, telemetry-deploy, d1-backup, release, test, lint-community, threat-intel-sync, preston-check)
/docs/   — design docs (architecture, portals-and-kpis, strategy/, sales/, etc.)
/docs/sales/   — playbook, promo-codes, first-five-targets exercise
```

## Updating this runbook

This file lives at `docs/operator-runbook.md` in the public repo. Keep it
current — every time a new resource is provisioned, a URL changes, or
an emergency procedure needs adjustment, update this file in the same
commit. The file is intentionally short on prose and long on tables so
it stays scannable at 3am during an incident.
