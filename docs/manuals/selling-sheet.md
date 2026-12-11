---
title: "Preston-Check"
subtitle: "Pre-deployment security audit for fintech, narrowed and curated"
audience: "prospective customers, partners, press"
date: "2026-12-09"
geometry: margin=0.75in
---

# Preston-Check

**362 hand-curated security checks across 33 reputable frameworks, plus 1,036
more promoted from a verified threat-intel pipeline. Open source. Your code
never leaves your machine.**

Pre-deployment security tools have a quality problem: scanners that try
to cover every domain end up covering none of them well. Preston-Check
is fintech-narrow on purpose — the hand-curated catalog is 362 checks
(342 main and 20 deep smart-contract) built from real production audits, not
50,000 generic patterns crawled from public repos. Lower noise. Higher signal. Faster scans. Cleaner reports your
auditor will actually read.

## What it covers

| Domain | Frameworks |
|---|---|
| Card payments | PCI-DSS v4.0 · PCI 3DS · EMVCo 3DS 2.x |
| EU finance | MiCA (2024) · TFR · PSD2 · DORA (2025) |
| US finance | NYDFS Part 500 · FinCEN 31 CFR · OFAC SDN |
| APAC | MAS TRM · APRA CPS 234 · RBI CSF |
| AML / sanctions | FATF Recommendations 2023 (incl. Travel Rule) |
| General security | SOC 2 (TSC 2017) · ISO 27001:2022 · ISO 22301:2019 |
| OWASP families | API Top 10 · Top 10 · Mobile MAS · LLM · Smart Contract |
| US framework | NIST CSF 2.0 · FIPS 203/204/205 (post-quantum) · SSDF 1.1 |
| Crypto custody | CCSS v9.0 |
| Cyber benchmarks | CIS Controls v8 |

Each check cites the framework control it stems from and (where
applicable) the real-world incident that motivated it. Wormhole bridge.
Cetus integer overflow. Beanstalk Farms governance attack. The catalog
is the post-mortem turned into automated regression tests.

## What makes it different

**Curated, not crawled.** 362 hand-curated checks where each has a name,
a story, and a citation. Not 50,000 patterns scraped from public
repos.

**AI auto-fix.** Pass `--ai-fix` and every finding comes with a
suggested unified-diff patch. Apply with `git apply`, ship the fix.

**Privacy-first.** Open-source scanner. Telemetry is opt-in.
`--airgap` blocks every outbound call. The privacy promise is
auditable in 30 lines of bash.

**One surface, every CI.** Same exit codes and the same Markdown
report whether you run it as a CLI, GitHub Action, GitLab CI job,
CircleCI step, Docker image, Homebrew install, or pre-commit hook.

**Compliance evidence bundles.** Filter by framework, generate a
PDF mapped to the control catalog, hand it to your auditor.

## Post-quantum readiness

Encrypted traffic and backups are being recorded today to be opened when a
large quantum computer exists, and a blockchain public key, once published,
never un-publishes. Nineteen checks (P-360 to P-378) find where your code
relies on cryptography a quantum computer defeats, rank it by urgency, and
show what would stop you migrating.

| Area | What it finds |
|---|---|
| Confidentiality (harvest now, decrypt later) | Classical key agreement with no ML-KEM hybrid; TLS capped at 1.2 or pinned to classical groups; static RSA key exchange; SSH, IPsec and WireGuard with no post-quantum protection; RSA and ECIES wrapping of stored data; AES-128 for long-lived data |
| Signatures and long-lived trust | RSA, ECDSA and EdDSA signing with no post-quantum signature; classical release and code-signing chains; classical CA keys and certificates valid for five years or more |
| Wallets, custody and ledgers | secp256k1 and Ed25519 signing with no EIP-1271 or ERC-4337 seam; threshold-ECDSA stacks; reused deposit addresses and Taproot exposure; pairing-based zk proofs |
| Adoption hygiene | Broken algorithms (SIKE, Rainbow) and pre-standard Kyber and Dilithium; hand-written lattice code; derandomised encapsulation; stateful LMS and XMSS keys with no state safety |
| Migration readiness | Hard-coded algorithms; columns and buffers too small for a 3.3 KB ML-DSA signature; no cryptographic inventory (CBOM) or migration plan; RSA and EC KMS and HSM key specs |

Mapped to NIST FIPS 203, 204 and 205, SP 800-208, NSA CNSA 2.0 and PCI DSS
4.0 requirement 12.3.3. Run only these checks with `preston-check --pqc`, or
set `pqc-only: 'true'` on the GitHub Action.

## Built from the 2026 incidents

When Binance lost about 6.3 billion dollars on 29 October, the intrusion was not
one bug: a trojanized developer tool, a fake job assignment, an internal AI tool
that reached other engineers' machines, a deployment token, and a signing
service that signed what it was asked to. Thirty-three checks look for the
repository-visible preconditions of that chain and of the other 2026 incidents,
and each one cites the incident that motivated it, labelled as reported.

| Area | What it finds |
|---|---|
| Custody signing chain (Binance, 13 checks) | EIP-7702 delegations from treasury accounts with no policy or revocation path; raw-sign surfaces and signing decisions that trust caller-supplied fields; pre-signed and durable-nonce transactions; deploy paths and AI agents that hold signing credentials; MPC retried after an abort; quorum keys kept together |
| Bridges and lending forks (4 checks) | A single verifier or DVN; mint amounts the signer does not constrain; fields concatenated before signing with no framing; exchange rates derived from balances, empty markets, spot-price valuation |
| CI and supply chain (7 checks) | Privileged workflows that run pull-request code; mutable action references and secret exposure; publish pipelines and registry tokens; install-time scripts; agent and IDE configuration; unverified installers; AI agents in CI reading untrusted text |
| Fintech, cloud and API (9 checks) | Cross-account cloud trust; keys beside ciphertext; webhook verification that fails open; third-party scripts on payment pages; non-production bridged to production; static payment credentials; OAuth token hygiene; phishing-resistant MFA; payment data in logs |

A source scan finds preconditions. It does not see a compromised laptop, an
employee persuaded to run a coding test, or a provider-side policy, and the
incident guide says so for each incident. Run these with `preston-check --tag
incident-2026`, or only the Binance chain with `--tag binance-2026`.

Seven further checks (tag `security-rings`) cover the host and the network edge, from
the Security Rings Cookbook: the SSH daemon after its own precedence rules, kernel
parameters, systemd service sandboxing, container privilege, firewall default
policy, forwarded-header trust and origins reachable without their edge, and the
cloud metadata service and unrestricted egress. They report only what a file
states, never a missing setting, and say so when a file needs more than a scanner
can know. Run them with `preston-check --tag security-rings`.

## How it works

```bash
brew trust --tap preston-check/tap
brew install preston-check/tap/preston-check
preston-check --high-and-up --ci --report security-audit.md
```

A typical fintech codebase scan completes in 30 seconds to 3 minutes
depending on size and severity filter. The report is plain Markdown
plus a PDF version, with three-tier triage (FAIL must fix, WARN review,
PASS / SKIP for context). Drop into your CI; fail the build on any
critical finding.

## Pricing

| | Free | Pro | Enterprise |
|---|---|---|---|
| Price | $0, no signup | $999/repo/yr or $4,999/yr unlimited | $29,999+/yr |
| Catalog | Every check (1,398) | Every check (1,398) | Every check + custom |
| AI augmentation | Bring your own API key | Bring your own API key | Bring your own API key |
| Markdown + local PDF reports | ✅ | ✅ | ✅ |
| Branded PDF reports | — | ✅ | ✅ |
| Multi-repo dashboard | — | ✅ | ✅ |
| Compliance evidence bundles | — | ✅ | ✅ |
| SSO (SAML / OIDC) | — | — | ✅ |
| White-label dashboards | — | — | ✅ |
| Custom check authoring | — | — | ✅ |
| SLA-backed support | — | — | ✅ |
| On-premise deployment | — | — | ✅ |

**OSS exemption** — repositories with a recognized open-source license
automatically get free Pro tier. Public security work makes the
community stronger; a fintech maintaining an open-source library
shouldn't pay to scan it.

## Why now

The fintech security landscape has gotten harder, not easier. MiCA
(EU 2024) and DORA (EU 2025) just landed. NYDFS Part 500 amendments
expanded MFA scope in 2023. Travel Rule enforcement is now active
across G20 jurisdictions. OWASP shipped a Smart Contract Top 10 in 2025.
The FATF Recommendations got a substantial update.

Most security tools haven't caught up. We have. Preston-Check ships a
weekly threat-intel auto-ingestion pipeline that drafts new checks
from CVE feeds and recent breaches, so the catalog grows faster than
humans alone can write it.

## Ready to start

```bash
curl -fsSL https://github.com/preston-check/preston-check/releases/latest/download/install.sh | sh
preston-check
```

Free forever. No signup. No telemetry by default. Apache 2.0.

For enterprise: `sales@preston-check.com`
For technical: `https://github.com/preston-check/preston-check`
For media: `press@preston-check.com`

---

*Preston-Check — named after the attacker, calibrated against 1.3
million logged session and request traces from the original incident,
maintained as a public-good open-source project.*
