# Post-Quantum Cryptography Coverage

Preston-Check ships a family of eighteen post-quantum checks, P-361 to P-378,
alongside the original readiness assessment P-360. Together they answer one
question for a fintech or custody codebase: *what in this repository stops
working, or stops being trustworthy, the day a cryptographically relevant
quantum computer exists, and how much of the migration work can already be
seen from the source?*

Run only these checks with `preston-check --pqc`, or select the fifteen that
map to a NIST FIPS standard with the compliance filter `--framework FIPS`. See
[Running the post-quantum checks](#running-the-post-quantum-checks).

## Why this matters now

A large quantum computer running Shor's algorithm breaks every public-key
scheme in common use: RSA of any size, finite-field Diffie-Hellman, and all
elliptic-curve schemes, including the P-256, P-384 and P-521 curves, secp256k1
(Bitcoin and Ethereum), Curve25519 and Ed25519 (Solana and most modern TLS and
SSH), and the pairing curves used for BLS signatures and zero-knowledge proofs.
Grover's algorithm only halves the effective strength of symmetric keys and
hashes, so those need a larger margin, not replacement.

The risk is not on the day such a machine appears. It starts earlier, in two
different ways that the checks treat differently:

- **Harvest now, decrypt later.** An adversary records encrypted traffic or
  copies encrypted backups today and decrypts them when the machine exists.
  Anything whose confidentiality must outlive that date (customer records,
  transaction data, wrapped data-encryption keys, archived backups) is already
  exposed if it relies on classical key exchange or classical key wrapping.
  This half of the problem is urgent and cannot be fixed retroactively.
- **Forgery later.** Signatures are not harvested; they are forged once the key
  can be recovered. This matters most for signatures that must stay trustworthy
  for years: firmware and code signing, long-lived certificate authorities,
  signed documents, and blockchain keys whose public half is published on a
  ledger and can never be un-published.

Fintech has a particular exposure because it combines long retention periods
(seven to ten years for financial records), immutable ledgers, and regulators
that now ask for migration plans.

## Standards and deployed reality

NIST published the first three post-quantum standards in August 2024: FIPS 203
(ML-KEM, key encapsulation), FIPS 204 (ML-DSA, signatures) and FIPS 205
(SLH-DSA, hash-based signatures). A fourth, FN-DSA (Falcon), is in draft as
FIPS 206, and NIST selected HQC in March 2025 as a backup key-encapsulation
mechanism. NIST SP 800-208 covers the stateful hash-based signatures LMS and
XMSS. The NIST transition report IR 8547 is final (published 27 October 2026):
quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, finite-field and
elliptic-curve Diffie-Hellman) are deprecated after 2030 and disallowed after
2035, with earlier dates for federal high-value assets and high-impact systems.
The report expects hybrids to be temporary, which is why the checks also look
for agility (an algorithm identifier on every key and envelope) and not only
for a hybrid. The NSA's CNSA 2.0 sets earlier dates for
national security systems (software and firmware signing first) and requires
AES-256, SHA-384 or stronger, ML-KEM-1024 and ML-DSA-87. The EU coordinated
roadmap and the UK NCSC timeline both put discovery and planning in the next
two years and full migration around 2035. Treat the dates as context; they are
published guidance that moves, and no check here depends on a date.

Deployment is further along than most roadmaps suggest. OpenSSL 3.5 includes
ML-KEM, ML-DSA and SLH-DSA and negotiates the hybrid X25519MLKEM768 group in
TLS 1.3 by default. OpenSSH 10.0 defaults to the hybrid mlkem768x25519-sha256
key exchange. Go 1.24 ships `crypto/mlkem` and negotiates X25519MLKEM768 by
default. JDK 24 added ML-KEM and ML-DSA. The major browsers and CDNs already
negotiate hybrid key exchange. The practical consequence: **a service that
pins its TLS groups to a classical list, or caps TLS at 1.2, is now actively
opting out of post-quantum protection that its platform would otherwise give
it.** That is a high-signal, low-false-positive finding, and P-362 looks for it.

## What each algorithm family means for a codebase

| Family | Quantum attack | What breaks | Migration target |
|---|---|---|---|
| RSA, DSA, finite-field DH/ElGamal | Shor | Key exchange, encryption, signatures, any size | ML-KEM, ML-DSA, SLH-DSA |
| ECDH, ECDSA, EdDSA, X25519, Ed25519, secp256k1 | Shor | Key exchange, signatures, wallet keys | ML-KEM (hybrid first), ML-DSA, SLH-DSA |
| BLS12-381, BN254 pairings (BLS signatures, Groth16, PLONK, KZG) | Shor | Signature aggregation, proof soundness | Hash-based proofs (STARK/FRI), PQ signatures |
| AES-128 | Grover | Effective strength about 64 bits | AES-256 |
| SHA-256 and larger | Grover (preimage), BHT (collision) | Margin reduced, not broken | SHA-384 or stronger where policy requires it |
| 3DES, RC4 and other legacy ciphers | Already weak classically | Out of scope here, covered by P-260 | AES-256 |

## The checks

Severity is the check's default weight for triage. The status a given finding
gets (`FAIL`, `WARN`, `PASS`, `SKIP`) depends on what the scan sees: a check
reports `SKIP` when the repository contains nothing it applies to, so a
codebase without a blockchain component is not penalised by the wallet checks.

| ID | Name | Severity | Flags | PASS means |
|---|---|---|---|---|
| P-361 | Post-Quantum Key Exchange Readiness | high | ECDH, DH, X25519 and sealed-box key agreement in application code | A post-quantum or hybrid KEM (ML-KEM, X25519MLKEM768, FrodoKEM, liboqs) is present in code, configuration or dependencies |
| P-362 | TLS Hybrid-KEM Compatibility | high | TLS capped at 1.2, key-exchange groups pinned to classical curves (including OpenSSL `SSL_CTX_set1_groups_list`), Go's `GODEBUG=tlsmlkem=0` / `tlssecpmlkem=0` switches, the rustls `ring` provider or a `kx_groups` list without a hybrid (FAIL for static RSA key exchange) | No ceiling, no classical-only pin (or a hybrid group is configured), no runtime switch, no static RSA suites |
| P-363 | SSH, VPN and IPsec Key Exchange | medium | `KexAlgorithms` pins without a PQ hybrid, with a classical group listed before it (the first group both sides support wins), or with a leading `-` that removes the hybrid from the defaults (by name or by an OpenSSH pattern that matches it); a leading `^` prepends, so the first listed algorithm decides, while `+` appends to the defaults and is not a finding; quoted values are read, and a parse that fails is a WARN and never a pass, `ssh-keygen` commands that generate classical keys (forgery class; OpenSSH has no post-quantum key type yet), RSA/DSA host keys, IKE without an additional key exchange, WireGuard peers without a preshared key | A PQ hybrid KEX, an IKE additional exchange, or a preshared key on every peer |
| P-364 | Signature Algorithm Agility | medium | RSA, ECDSA and EdDSA signing in JWT, JCA, Go, Python, Rust, .NET and WebCrypto code | ML-DSA, SLH-DSA, FN-DSA or LMS/XMSS is present alongside |
| P-365 | Release and Code-Signing Chain | medium | Release, container and package signing steps (cosign, gpg, jarsigner, signtool, codesign) | A PQ or hash-based signing path is configured |
| P-366 | Long-Lived Certificates and Private PKI | medium | Classical CA and certificate key generation; certificate lifetimes of five years or more (always reported) | PQ or composite certificate generation is also present |
| P-367 | Asymmetric Key Wrapping of Stored Data | high | RSA-OAEP, ECIES, ECDH-ES, sealed boxes, PGP and classical age recipients, KMS RSA wrapping; one command or recipients file addressed to both a post-quantum (`age1pq1`) and a classical age recipient; a pin of age older than 1.3.0, the first release with post-quantum recipients | A post-quantum KEM or `age1pq1` recipient is present alongside (SKIP when nothing is wrapped asymmetrically; a post-quantum-only age recipient is not a finding) |
| P-368 | Symmetric Key Strength After Grover | low | AES-128 for long-lived data | Never passes: reports AES-128 where found, SKIP otherwise |
| P-369 | Wallet and Custody Signing Lock-In | high | Raw `ecrecover`, secp256k1 and Ed25519 wallet keys, threshold-ECDSA stacks (always reported) | Signature validation is pluggable (EIP-1271, ERC-4337) or a PQ signing path is present |
| P-370 | Public-Key Exposure and Address Reuse | medium | Fixed deposit and hot-wallet address constants; Taproot and P2PK outputs (always reported) | Per-deposit HD derivation is present alongside the constants |
| P-371 | Pairing-Based Cryptography and zk Proof Systems | medium | BN254 and BLS12-381 pairings, Groth16, PLONK, KZG, BLS signatures | A hash-based proof system (STARK/FRI) is present alongside |
| P-372 | Broken and Pre-Standard PQ Algorithms | critical | SIKE/SIDH and Rainbow (FAIL); round-3 Kyber, Dilithium, SPHINCS+ and the X25519Kyber768Draft00 hybrid | Only final FIPS 203/204/205 algorithm names appear |
| P-373 | PQ Implementation Hygiene | high | Hand-written lattice arithmetic in application code; derandomised encapsulation outside tests (FAIL); a file that combines a classical key agreement with ML-KEM by hand and names no published hybrid construction (X-Wing, HPKE) | Vetted libraries only |
| P-374 | Stateful Hash-Signature State Safety | high | LMS, HSS and XMSS in files with no sign of durable, atomic state handling | Every such file persists state atomically or uses an HSM |
| P-375 | Crypto-Agility: Hard-Coded Algorithms | medium | Five or more hard-coded algorithm sites across three or more files with no configuration or registry indirection | Algorithms come from configuration or a registry, or there are few enough sites to migrate by hand |
| P-376 | PQ Size-Assumption Blast Radius | medium | Signature, key, ciphertext, certificate and token columns too small for the smallest post-quantum artefact of their kind (signature 2,420 bytes, lattice key 800, certificate 3,932, token 3,443 characters; a text column needs 4/3 of the bytes); constants and buffers sized for 64-byte signatures and 32 or 33-byte keys | Never passes: SKIP when no small fixed sizes are found |
| P-377 | Crypto Inventory (CBOM) and PQC Migration Plan | medium | Classical public-key crypto in use with no CBOM and no written migration plan with a timeline | A CBOM and a plan both exist |
| P-378 | KMS and HSM Key-Spec PQ Readiness | medium | RSA and EC key specs in Terraform, CloudFormation, CLI and PKCS#11 configuration | PQ key specs are provisioned, or keys are symmetric-only |

P-360, the original readiness assessment, is unchanged. It remains the coarse
umbrella signal; P-361 to P-378 are the specific, actionable checks the
roadmap in `docs/crypto-coverage.md` promised once FIPS 203, 204 and 205 were
routinely deployed.

### Why artefact sizes get their own check

Post-quantum artefacts are an order of magnitude larger than the classical ones
they replace. An ML-DSA-65 signature is 3,309 bytes and its public key 1,952
bytes; ML-DSA-44 uses 2,420 and 1,312, and ML-DSA-87 uses 4,627 and 2,592. An
ML-KEM-768 public key is 1,184 bytes and its ciphertext 1,088. The smallest
SLH-DSA signatures are 7,856 bytes. A 64-byte Ed25519 signature fits in almost
anything; these do not. Migrations stall on this more often than on the
cryptography: a `VARCHAR(255)` signature column, a 4 KB cookie carrying a JWT,
a message format with a fixed field, calldata gas on a blockchain. P-376 finds
the places where today's sizes are baked in. A column is flagged when it cannot
hold the smallest post-quantum artefact of its kind: a signature of 2,420 bytes
(ML-DSA-44), a lattice public key of 800 (ML-KEM-512), a ciphertext of 768, a
minimal certificate of 3,932, or a token of 3,443 characters; a text column
needs four thirds of the bytes because the same data is base64.

## Design decisions

**Harvest-now-decrypt-later is weighted above forgery.** Key exchange and key
wrapping (P-361, P-362, P-367) default to high because the exposure is already
accruing. Signature checks default to medium because they bite later, with the
exception of the wallet and custody checks, where a published public key makes
the exposure permanent.

**Findings are locations, never text.** A matched source line can carry a secret: a literal key in `new Wallet("0x...")`, a `-storepass` flag, a one-line JWK with its private parameter, a mnemonic, and reports travel to CI artifacts. A first design masked credentials inside the echoed line and a second made the masking fail-safe, but automated review kept finding bypasses of each (quote styles, typed declarations, digit-only and alternating-hex tokens, masking order, unbalanced quotes), which is the nature of deciding what part of arbitrary text is safe to print. So no text from a scanned file is printed at all: a finding is a `file:line` location, which is what an IDE, a CI annotation or an auditor navigates by, and the check's message says what was looked for. Two tests hold the line: a static test fails if any findings argument bypasses the location-only formatter, and a behavioural test plants fifteen fake credentials in a fixture tree, in the shapes a masking approach misses, and fails if any reaches any check's output.\n\n**Static analysis has a ceiling, and the checks say so.** A repository cannot
reveal which TLS group a deployed load balancer negotiates, or what a SaaS
vendor uses internally. The checks cover what source, configuration, IaC and
CI definitions state. Where the answer needs runtime evidence, the check asks
for the inventory (P-377) rather than guessing.

**Near-misses are tested, not just hits.** Each check ships with a clean
fixture containing the look-alikes that cause false positives in this domain:
the RainbowKit wallet library next to the Rainbow signature scheme, `intt` and
`entity` next to an `ntt` transform, the word "kyber" in prose, a test file
using RSA on purpose.

**Test code and vendored code are excluded**, as in the other checks: paths
under `tests/`, `__tests__/`, `spec/`, `node_modules/`, `vendor/`, build output
and generated directories do not count.

## Running the post-quantum checks

```
preston-check --pqc                    # only the post-quantum family (P-360..P-378)
preston-check --framework FIPS         # the fifteen checks mapped to a NIST FIPS standard
preston-check --tag pqc --verbose      # the same selection, with findings
preston-check --pqc --ci               # fail the build on any post-quantum FAIL
```

In GitHub Actions, set the `pqc-only` input:

```yaml
- uses: preston-check/preston-check@v1
  with:
    pqc-only: 'true'
    fail-on: high
```

The family is tagged `pqc` in its metadata, which is what `--pqc` and `--tag`
select. Fifteen of the nineteen also carry a `NIST-FIPS` framework token (FIPS 197,
203, 204 or 205), so the existing `--framework FIPS` filter reaches them for
compliance reporting. P-370, P-371, P-375 and P-377 have no honest FIPS mapping
and are reached only through `--pqc` or `--tag pqc`.

## Reading the results

A `FAIL` means something is broken today regardless of quantum computers: a
broken post-quantum algorithm (SIKE, Rainbow), static RSA key exchange,
derandomised encapsulation in production code. A `WARN` means the code relies
on a quantum-vulnerable primitive with no sign of a migration path. A `PASS`
means the relevant surface exists and is handled. `SKIP` means the check found
nothing it applies to.

A reasonable remediation order is: stop actively blocking post-quantum
protection (P-362, P-363); inventory what you have (P-377, P-375); protect
data that must stay confidential for a decade (P-367, P-361); make signature
formats and storage able to hold post-quantum sizes (P-376); then plan the
signature migration for long-lived trust (P-364, P-365, P-366), and for any
custody component, the wallet checks (P-369, P-370).

## Standards mapping

| Standard | Checks |
|---|---|
| NIST FIPS 203 (ML-KEM) | P-361, P-362, P-363, P-367, P-372, P-373, P-376, P-378 |
| NIST FIPS 204 (ML-DSA) | P-364, P-365, P-366, P-369, P-372, P-373, P-376, P-378 |
| NIST FIPS 205 (SLH-DSA) | P-364, P-365, P-369, P-372, P-373, P-374 |
| NIST FIPS 197 (AES) | P-368 |
| NIST SP 800-208 (LMS, XMSS) | P-365, P-374 |
| NIST IR 8547 (transition) | P-375, P-376, P-377 |
| NIST CSF 2.0 PR.DS | P-361, P-362, P-363, P-364, P-366, P-367, P-368, P-369, P-370, P-371, P-372, P-373, P-374, P-375, P-376, P-377, P-378 |
| PCI DSS 4.0 req. 3.6 (key management) | P-367, P-368 |
| PCI DSS 4.0 req. 4.2.1 (strong cryptography in transit) | P-361, P-362, P-363 |
| PCI DSS 4.0 req. 12.3.3 (cipher inventory and response plan) | P-366, P-375, P-377 |
| ISO 27001:2022 A.8.24 (use of cryptography) | P-361, P-362, P-363, P-364, P-365, P-366, P-367, P-368, P-369, P-370, P-371, P-375, P-377, P-378 |
| NSA CNSA 2.0 | P-361, P-362, P-363, P-364, P-365, P-366, P-367, P-368, P-372, P-373, P-374, P-377, P-378 |

PCI DSS requirement 12.3.3 is worth noting for payments teams: it already
requires an inventory of the cipher suites and protocols in use and a
documented plan to respond to anticipated changes in cryptographic
vulnerabilities, which is what P-377 looks for evidence of.

## Cross-check against the Post-Quantum Cookbook

The checks were measured against the Post-Quantum Cookbook, a reference written
on 2026-12-10 in which every example was compiled and run and every claim is
labelled RAN, READ or JUDGEMENT. `tests/lib/test_pqc_cookbook.sh` encodes its
tables as data and fails when a check disagrees with a row, so the reference is
a test and not a paragraph to paraphrase. It pins the sizes quoted here and in
P-376 (and the cookbook's own token arithmetic: a 302-byte token with an
Ed25519 signature is 3,443 bytes with ML-DSA-44 and 4,628 with ML-DSA-65, which
no longer fits the 4,096-byte cookie floor), and it found these disagreements:

- A post-quantum-only `age` recipient (`age1pq1…`) was reported by P-367 as a
  classical wrapping site. The cookbook's lesson 11 names this exact defect. A
  post-quantum recipient is now recognised as the migrated state, a file
  addressed to both kinds is reported (the age specification says they should
  not share a file), and a pin of age older than 1.3.0, the first release with
  post-quantum recipients, is reported as the largest exposure within the
  team's control.
- P-362 did not look for what silently turns the hybrid off: Go's
  `GODEBUG=tlsmlkem=0` and `tlssecpmlkem=0` (also as `//go:debug` and a
  `godebug` line in `go.mod`), the rustls `ring` provider and a custom
  `kx_groups` list, and OpenSSL `SSL_CTX_set1_groups_list`. P-363 passed a
  `KexAlgorithms` list that names the hybrid but puts a classical group first,
  although the client negotiates the first group both sides support.
- P-376 flagged only columns of 512 characters or fewer, so a
  `signature VARCHAR(2048)` column, which cannot hold any ML-DSA signature,
  passed.
- This document and P-364 described NIST IR 8547 as a draft. It was finalised
  on 2026-10-27: quantum-vulnerable public-key algorithms are deprecated after
  2030 and disallowed after 2035.
- Nothing looked for `ssh-keygen` key generation in scripts and workflows, or
  for a hybrid whose combiner is written by hand (lesson 2: a hybrid is only as
  good as its combiner).

Cookbook items that no source scan can verify, and which these checks therefore
do not claim to: the negotiated group of a live connection and the edge, origin
and tunnel legs behind it; whether an algorithm identifier is carried on every
key and envelope and the algorithm is named rather than inferred from a length
(lesson 4); whether a key loader refuses a classical-only key (lesson 3); who
holds a hybrid recipient key and where the unlock material lives (custody beats
algorithm, lesson 13); a claims register and drills; and the WebAuthn and COSE
algorithm lists, which have no deployable post-quantum alternative to move to
yet. The cookbook's other point about proportion applies to how these results
are used: none of the large 2026 losses involved broken cryptography, so this
family answers captured data being opened later and belongs beside signing
policy and endpoint hygiene, not ahead of them (see `docs/incident-coverage.md`).

## Limitations

These checks read source, configuration, infrastructure-as-code, CI
definitions and documentation. They do not observe a running system, so they
cannot say which group a deployed endpoint negotiates, what a third-party API
uses, or what is inside a binary. Pattern-based detection has a false-positive
rate that the check metadata records honestly (`false_positive_rate`); the
agility and size checks are the noisiest and are intended to start a
conversation, not to gate a build on their own. For runtime confirmation,
pair them with a TLS scan of your public endpoints and a review of vendor
roadmaps.
