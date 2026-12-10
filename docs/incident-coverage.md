---
title: "Incident Coverage: the 2026 Binance Breach and What Else Went Wrong"
---

# Incident Coverage: the 2026 Binance Breach and What Else Went Wrong

This document records which recent incidents the Preston-Check catalog is built to catch, which checks answer each one, and, just as importantly, what a scanner that only reads source code cannot see. It was written in December 2026 after a run of high-profile breaches, with the Binance theft of 29 October 2026 as the priority case. Every claim about an incident is labelled by who made it: the victim, a researcher, or an anonymous claimant. Where sources disagree the disagreement is stated and not resolved by guessing.

A static scanner reads a repository. Most of what happened at Binance happened on laptops, in an internal tool and inside a signing service's runtime, none of which a source tree contains. The checks below find the repository-visible preconditions: the missing policy, the broad credential, the unreviewed deploy path, the signing interface that accepts too much. They do not detect an attack in progress, and they cannot tell you that an employee was socially engineered.

## How incidents are mapped to checks

Each new check records the incident that motivated it in its `origin` field, with the same labelling: reported, not independently reproduced, and no post-mortem relied on unless one is named. A check never claims to have predicted an incident. It claims to flag a condition that the incident, as reported, depended on. All of the checks in this family report `file:line` locations only and never quote scanned text, so a finding cannot leak a credential that happens to sit on the matched line.

The thirty-three checks in this family carry the tag `incident-2026`, so they run together with `preston-check --tag incident-2026`. The nine tied to the Binance signing chain also carry `binance-2026`, and the thirteen custody signing-chain checks carry `custody-signing`. By family: custody signing chain P-379 to P-390 and P-395 (thirteen), bridges and lending forks P-391 to P-394 (four), CI and supply chain P-560 to P-566 (seven), fintech, cloud and API P-580 to P-588 (nine).

## The Binance breach, 29 October 2026

### What is established

Roughly 6.3 billion US dollars in digital assets left Binance hot wallets across about ten blockchains on 29 October 2026 (TRM Labs counts 6.36 billion on Ethereum, Bitcoin, Tron, the XRP Ledger, Solana, Arbitrum, Avalanche, Optimism, Base and Polygon; other outlets give 6.3 to 6.43 billion, and the frozen amount is given as roughly 2.7, 2.8 and 3 billion by TRM Labs, Chainalysis and Binance respectively). The FBI and TRM Labs attribute the theft to TraderTraitor, the North Korean unit associated with the Lazarus Group. Binance published an incident report on 3 November, and the account of the intrusion below is taken from that report as relayed by The Register and the Wikipedia article that cites it, and from TRM Labs for the on-chain mechanism.

Binance's report describes a multi-stage intrusion, not a single vulnerability. In June, a wallet DevOps engineer, called Engineer A in the report, installed a malicious copy of Homebrew; Binance's security team detected it and removed it quickly, but by then the attacker had learned who A worked with. In September, a second engineer, Engineer B, was approached on a job-hunting platform by someone posing as a recruiter and then as the chief executive of a fictitious company, and was asked to download a code repository onto a company-issued computer as a technical assessment. According to Binance's report the code replaced a legitimate development tool component, the `pyenv` executable under Homebrew, with a malicious copy that contacted an attacker server and removed its traces, and the endpoint security product did not detect it. On 20 October the attacker used B's machine and an internal AI tool to reach the computers of Engineer A and of another wallet software developer, collecting credentials and a container deployment token. On 29 October the attacker used a third engineer's computer, Engineer C's, together with the credentials taken from A, to deploy a container. Binance's own summary is that it "was not a single isolated breach or a simple phishing incident."

On chain, TRM Labs describes a deliberate rehearsal. The operator funded a wallet with three small Tornado Cash withdrawals on 28 October, tested attack code on two wallets early on the 29th and rehearsed the final version on a third. About four hours before the theft, code was installed on a Binance hot wallet. Just after 20:00 UTC the XRP Ledger, Solana and Optimism wallets were drained, the Bitcoin hot wallet sent 18,270 BTC and the Tron wallet sent about 612.7 million USDT, and at about 20:20 UTC fifty pre-signed EIP-7702 authorizations were submitted on Ethereum. Each authorization was signed by the Binance hot wallet and pointed at a sweeper contract that took instructions only from the operator. Signing fifty consecutive nonces guaranteed that one would still be valid when the transaction executed. The Ethereum hot wallet was swept at 20:23:24 UTC, followed by further sweeps until about midnight and a second wave on Avalanche and Polygon around 23:05 UTC.

Two points about EIP-7702 are worth stating plainly because several outlets garble them. It is not a multi-signature protocol; it is a feature of the 2025 Pectra upgrade that lets an ordinary externally owned account sign an authorization that delegates its behaviour to a smart contract, after which every call to that account runs the contract's code. And the reason halting withdrawals did not stop the attack is that the delegation was granted directly on Ethereum, outside Binance's own systems, and one post-mortem write-up reports that Binance's MPC-controlled wallets had no single private key that could be used to clear a malicious delegation, so engineers had to write custom code to do it (Binance's own report, as relayed by the sources below, does not give that detail).

### What is not established

Binance has not disclosed implant hashes, domains or addresses for the `pyenv` stage, and has not described how the internal AI tool allowed one engineer's compromise to reach another's machine. ReversingLabs reviewed the disclosed file operations (a 3,414-byte file swapped over the 3,344-byte `pyenv` under `/opt/homebrew/Cellar/pyenv/2.8.0/libexec/`), found them consistent with Binance's timeline, and could not find a matching sample in its own data. It also notes that the June stage, which Binance linked to a public write-up about a macOS stealer spread by fake Homebrew advertising, could not be confirmed as the same campaign. TRM Labs' conclusion that the attacker obtained the ability to make the hot-wallet signing system sign transactions of its choosing across chains is an assessment of the most likely explanation, not a disclosed fact. An independent review Binance commissioned has not been published. The reported laundering path (stablecoin sales to professional fillers through intent-based contracts, lending-protocol borrowing, peel chains) is outside what any source scanner can address.

### Step by step: what each stage depended on, and which check answers it

| Stage in the reported chain | Condition a repository can show | Checks |
|---|---|---|
| Tampered developer tooling installed from the internet (June) | Bootstrap scripts and docs that pipe a download into a shell or install from an unverified source | P-565 |
| Fake interview task run on a company laptop (September) | A written untrusted-code and endpoint isolation policy for people who hold custody access | P-395 |
| Malware on a laptop with repository access | Install-time and tool-config execution surfaces that persist on a developer machine | P-563, P-564 |
| Internal AI tool used to reach other engineers' machines (20 October) | Agents and automation holding deploy, signing or wallet credentials, with no approval step | P-386, P-566 |
| Deployment token used to push a container into the wallet environment (29 October) | A deploy path that reaches the signing environment without review or an environment gate | P-385, P-560, P-561, P-562 |
| Signing service signs what the attacker asks for | A raw-sign surface, signing decisions that trust caller-asserted fields, no per-request policy | P-382, P-383 |
| One compromise reached ten chains | Signing keys and approval paths shared across chains and tiers; quorum keys co-located | P-384, P-390 |
| Fifty pre-signed delegations covering consecutive nonces | Pre-signed and durable-nonce transactions, and signing of arbitrary authorization tuples | P-387, P-379 |
| EIP-7702 delegation to a sweeper contract | No policy rejecting or constraining type-4 delegations from treasury accounts; code that assumes an address with no code is a plain account | P-379, P-380 |
| No way to clear the delegation; withdrawal halt ineffective | No delegation monitoring and no rehearsed revocation path | P-381 |
| Hot wallet held more than needed | Hot-wallet concentration limits and withdrawal controls | P-316, P-77, P-322, P-329 |

Existing checks that the Binance chain also touches, and that were already in the catalog before this work, are P-311 (private key and mnemonic exposure), P-312 (HSM integration for production signing), P-314 (MPC and threshold signature usage), P-318 (seed phrase handling), P-320 and P-56 (multi-signature and approval discipline) and P-355 (blind signing prevention). They address signing hygiene in general and did not need to change.

### What no source scan will tell you

A repository cannot show that a laptop is clean, that an employee will refuse a coding assignment from a stranger, that the endpoint product detects a swapped binary, or how an internal AI tool brokers access between machines. It cannot show the runtime policy configured inside an MPC or custody provider, whether alerts on delegation authorizations are actually wired to a pager, or whether the revocation procedure written in a runbook works. P-381 and P-395 look for the written evidence; they cannot judge it. The honest use of this family is as a checklist of the code-and-config preconditions, to be paired with endpoint controls, provider-side policy and a rehearsed incident process.

## The Nestlé incident, December 2026

This is recorded as claims because the vector is undisclosed. Nestlé said on 7 December that it was investigating indications of a cybersecurity incident and had engaged outside experts. On 10 December it updated that statement: an unauthorized third party accessed some company data, including employee information and certain consumer and partner data, with no impact on operations found, and authorities and affected individuals were being notified. Nestlé has not acknowledged a ransom demand and has not said how access was gained.

Everything else is from the claimants and from analysts reading their samples. A group calling itself Emperador posted a claim on 6 December demanding 80 million dollars in Bitcoin or Monero and setting a deadline of about 26 December, asserting 51 GB across roughly 360,000 files, about 987,900 employee records, 138,421 ID photos and 24.4 million payment-related log messages. A second group, The Cabal, claimed on 7 December to have breached a Microsoft Entra directory and published about 987,400 user records. A French outlet that examined Emperador's sample could not confirm its authenticity; the sample held roughly 500 Entra accounts, most of them external guests, with log timestamps from 8 October. Symantec describes Emperador as a new operation run by a group it tracks as Imperialis, active since August 2026. Whether the two groups share data, or how either obtained it, is not established.

Because the vector is not known, no check claims to detect it. The one connection the catalog draws is deliberately weak: P-588 (sensitive payment data in logs) cites the claimed payment-log volume as context only, and rests on the general risk of verbose payment logging. Identity-directory breaches are better answered by controls outside source code, although P-587 (phishing-resistant MFA as code) and P-586 (integration OAuth token hygiene) cover the repository-visible parts of that surface.

## The rest of the review

The same review looked at the other incidents reported in 2026 across DeFi and bridges, the software supply chain, AI agents in CI, and fintech and cloud. The table maps each to the checks that were written or already existed. The incident details are those recorded in each check's `origin` field, which in every case is taken from vendor, researcher or project write-ups and not independently reproduced here; figures are as reported.

| Incident (as reported) | Failure class | Checks |
|---|---|---|
| KelpDAO rsETH, April (about 292 million; the cause is disputed) | A bridge relying on a single verifier | P-391 |
| Resolv USR, March (about 25 million) | A mint amount supplied by a compromised signing key | P-392 |
| Wanchain Cardano to BNB bridge, July (about 10 million) | Message fields concatenated without framing before signing | P-393 |
| Tectonic, Kava Lend, Makina lending forks | Balance-derived exchange rates, empty-market share minting, spot-price valuation, collateral on retired markets | P-394, with P-306 for oracle reads |
| TanStack, AsyncAPI, Grafana, Trivy action, hackerbot-claw | Privileged workflows running attacker-controlled code, mutable action references, cache poisoning into release jobs, prompt injection of agents in CI | P-560, P-561, P-562, P-566 |
| Shai-Hulud and ChainDrop npm worms, TrapDoor, axios, Injective SDK | Install-time code execution, persistence in developer tooling, push-to-publish pipelines, long-lived registry tokens | P-562, P-563, P-564 |
| Qubole cross-account role abuse (reported by Wiz) | Third-party trust policies naming an account root with no condition; secrets in function environments | P-580, P-581 |
| Payment-processor intrusions reported in November | Encryption keys recoverable beside the ciphertext they protect | P-581 |
| CVE-2026-41432 and related webhook-forgery advisories | Webhook verification that fails open, including an empty default secret | P-582 |
| Payment-widget skimmer on about 80 newspaper checkouts (Guardio) | Third-party scripts and a missing or weak CSP on payment pages | P-583 |
| CRAFTY FALCON reported intrusions (attribution unconfirmed) | Exposed non-production environments bridged to production; payment APIs callable with static credentials | P-584, P-585 |
| Sinqia and Pix, August 2025 | Payment initiation authorised by a vendor's static credential | P-585 |
| Klue, June 2026 | Dormant service-account credentials and unbounded integration OAuth tokens | P-586 |
| Jack Henry vishing campaign, 31 August 2026 | Help-desk and SMS-based factors where phishing-resistant MFA was required | P-587 |

## Limits that apply across the whole family

Several checks are intentionally conservative about what they claim. P-560 follows the repository's own workflows and not artifacts that a `workflow_run` job downloads and then runs. P-566 detects an actor gate by the presence of its vocabulary on an `if:` line, not by whether the gate is correct. Branch protection, whether a deployment environment really has reviewers, and settings made in a cloud or identity console are not source and cannot be seen. P-565 cannot tell a command from prose in a README. P-586 relies on a written note to treat an integration as retired. P-583 cannot see a content security policy set at a CDN or ingress outside the repository. Checks that judge by vocabulary carry a high false-positive rating in their metadata and report as warnings, not failures, so they inform review without blocking a build on a guess. The checks that fail a build are limited to conditions that are unambiguous in source, such as a privileged pull-request workflow that checks out fork code while holding secrets.

## Sources

The Binance account is drawn from [the Wikipedia article on the 2026 Binance hack](https://en.wikipedia.org/wiki/2026_Binance_hack), which cites Binance's 3 November incident report, [The Register's account of the fake job interview](https://www.theregister.com/security/2026/11/03/north-korean-fake-job-interview-led-to-63b-binance-heist/5307398), [the TRM Labs analysis of the on-chain theft](https://www.trmlabs.com/resources/blog/north-korea-steals-usd-6-36-billion-from-binance-in-the-largest-hack-in-history), and [ReversingLabs' review of what it could and could not confirm](https://www.reversinglabs.com/blog/binance-heist-what-we-know-and-what-rl-sees-in-tradertraitors-toolkit). The Nestlé account is drawn from [Help Net Security's report on the competing claims](https://www.helpnetsecurity.com/2026/12/09/nestle-cyberattack-breach-claims/). The remaining incidents are as recorded in each check's `origin` metadata.
