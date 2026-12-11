#!/usr/bin/env python3
"""tools/ingest_sources.py

All ingester source modules in one file. Each source exposes:
  - ID (str)
  - POLL_SECONDS (int)
  - BUDGET_USD_DAILY (float | None)
  - PROACTIVE (bool) — whether this is a tier-1 proactive source
  - fetch(state) -> list[CandidateRecord], dict (new state)

The unified runner in tools/ingest_runner.py dispatches to a source by
ID. Adding a new source = adding a new function here and registering
it in SOURCES at the bottom.

Reactive sources (post-disclosure):
  - kev: CISA Known Exploited Vulnerabilities (highest signal)
  - ghsa: GitHub Security Advisories
  - nvd: NIST National Vulnerability Database
  - osv: OSV.dev (multi-ecosystem)

Proactive tier-1 sources (pre-disclosure or early disclosure):
  - github_trending: GitHub repos with exploit/PoC topics
  - abuse_ch: ThreatFox IOC feed
  - reddit: security-related subreddits
  - mastodon: infosec Mastodon hashtag feed
  - mailing_list: oss-security archive
  - conference_zdi: Trend Micro Zero Day Initiative advisories

Stub for tier-3 (commercial threat-intel partner feed):
  - partner_feed: interface stub; activated when operator picks a vendor
"""

from __future__ import annotations

import concurrent.futures
import datetime as _dt
import html
import json
import re
import sys
import time
import urllib.error
import urllib.request
from typing import Any

from ingest_common import (
    HTTP_TIMEOUT,
    USER_AGENT,
    CandidateRecord,
    http_get_json,
    http_get_text,
    http_get_text_ex,
    note_content_failure,
    note_fetch,
    now_iso,
    scrub_error,
)


_FINTECH_KEYWORDS = (
    "java",
    "kotlin",
    "typescript",
    "javascript",
    "node",
    "node.js",
    "python",
    "golang",
    "go ",
    "rust",
    "solidity",
    "move",
    "ruby",
    "php",
    ".net",
    "csharp",
    "c#",
    "spring",
    "fastapi",
    "django",
    "rails",
    "express",
    "next.js",
    "openzeppelin",
    "anchor",
    "fireblocks",
    "stripe",
    "plaid",
    "redis",
    "postgres",
    "mongodb",
    "kafka",
    "rabbitmq",
    "vault",
    "smart contract",
    "ethereum",
    "bitcoin",
    "solana",
    "evm",
    "defi",
    "wallet",
    "private key",
    "multisig",
    "sql injection",
    "xxe",
    "deserialization",
    "ssrf",
    "rce",
    "authentication bypass",
    "authorization",
    "sensitive data exposure",
    "race condition",
    "timing attack",
    "supply chain",
    "fintech",
    "banking",
    "payment",
    "kyc",
    "aml",
    # Blockchain security attack vectors
    "reentrancy",
    "flash loan",
    "oracle manipulation",
    "price oracle",
    "rugpull",
    "rug pull",
    "bridge exploit",
    "cross-chain bridge",
    "wallet drain",
    "wallet drainer",
    "seed phrase",
    "mnemonic",
    "delegatecall",
    "selfdestruct",
    "integer overflow",
    "integer underflow",
    "signature replay",
    "front-running",
    "frontrunning",
    "sandwich attack",
    "mev",
    "token approval",
    "approval phishing",
    "crypto theft",
    "stolen funds",
    # Web3 / DeFi ecosystem
    "web3",
    "nft",
    "dao",
    "yield farming",
    "liquidity pool",
    "polygon",
    "arbitrum",
    "optimism",
    "avalanche",
    "layer 2",
    "l2",
    "uniswap",
    "aave",
    "compound",
    "chainlink",
    "metamask",
    "phantom wallet",
    "cold wallet",
    "hot wallet",
    "hardware wallet",
    "ledger nano",
    "trezor",
    # Key management & cryptography
    "hsm",
    "hardware security module",
    "key management",
    "key ceremony",
    "key derivation",
    "pki",
    "certificate authority",
    "code signing",
    "cryptographic",
    "elliptic curve",
    "secp256k1",
    "ed25519",
    "ecrecover",
    "keccak256",
    "entropy",
    "prng",
    "random number generator",
    "side channel",
    "timing attack",
    "differential power analysis",
    "cold boot attack",
    # On-chain monitoring terms
    "chainalysis",
    "on-chain",
    "mempool",
    "gas",
    "nonce reuse",
    "reorg",
    # Dark web / crimeware targeting digital assets
    "drainer kit",
    "wallet drainer kit",
    "crypto drainer",
    "clipper malware",
    "clipboard hijack",
    "cryptostealer",
    "crypto stealer",
    "hack kit",
    "exploit kit",
    "malware kit",
    "crimeware",
    "darknet market",
    "dark web market",
    "underground forum",
    "telegram drainer",
    "telegram bot drainer",
    "initial access broker",
    # Named infostealer families that specifically target crypto wallets
    "redline stealer",
    "raccoon stealer",
    "vidar stealer",
    "mars stealer",
    "azorult",
    "lumma stealer",
    "aurora stealer",
    "otter stealer",
    # Wallet file targets (what stealers hunt for)
    "wallet.dat",
    "keystore.json",
    "metamask seed",
    "exodus wallet",
    "atomic wallet",
    "electrum wallet",
    "phantom seed",
    # Approval / phishing kit patterns
    "approval exploit",
    "permit2",
    "setapprovalforall",
    "ice phishing",
    "connect wallet",
    "wallet connect phishing",
)


def _is_fintech_relevant(text: str) -> bool:
    if not text:
        return False
    lower = text.lower()
    return any(kw in lower for kw in _FINTECH_KEYWORDS)


def _cwes_from_str(s: str) -> list[str]:
    return list(set(re.findall(r"CWE-\d+", s or "")))


def _cap_processed(state: dict, max_keep: int = 5000) -> None:
    proc = state.get("processed_ids", [])
    if len(proc) > max_keep:
        state["processed_ids"] = proc[-max_keep:]


def _kev_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    data = http_get_json(url)
    if not data:
        return [], state
    state["last_run"] = now_iso()
    records: list[CandidateRecord] = []
    seen = set(state.get("processed_ids", []))
    for v in data.get("vulnerabilities", []):
        cve_id = v.get("cveID")
        if not cve_id or cve_id in seen:
            continue
        desc = v.get("shortDescription", "") or v.get("vulnerabilityName", "")
        rec: CandidateRecord = {
            "source": "kev",
            "source_id": cve_id,
            "fetched_at": now_iso(),
            "title": v.get("vulnerabilityName") or cve_id,
            "description": desc,
            "severity": "critical",
            "cwe": _cwes_from_str(desc),
            "languages": [],
            "frameworks": [v.get("vendorProject", ""), v.get("product", "")],
            "references": [v.get("notes", "")] if v.get("notes") else [],
            "raw": v,
            "confidence": 0.95,
            "proactive": False,
        }
        records.append(rec)
        seen.add(cve_id)
        state.setdefault("processed_ids", []).append(cve_id)
    state["last_successful_fetch"] = now_iso()
    state.setdefault("stats", {}).update(
        {
            "total_fetched": state.get("stats", {}).get("total_fetched", 0)
            + len(data.get("vulnerabilities", [])),
            "total_relevant": state.get("stats", {}).get("total_relevant", 0) + len(records),
        }
    )
    _cap_processed(state)
    return records, state


def _ghsa_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    url = "https://api.github.com/advisories?per_page=100&sort=published"
    data = http_get_json(url, headers={"Accept": "application/vnd.github+json"})
    if not data:
        return [], state
    state["last_run"] = now_iso()
    records: list[CandidateRecord] = []
    seen = set(state.get("processed_ids", []))
    items = data if isinstance(data, list) else data.get("items", [])
    for adv in items:
        adv_id = adv.get("ghsa_id")
        if not adv_id or adv_id in seen:
            continue
        desc = adv.get("description", "") or adv.get("summary", "")
        if not _is_fintech_relevant(desc + " " + adv.get("summary", "")):
            seen.add(adv_id)
            state.setdefault("processed_ids", []).append(adv_id)
            continue
        sev = (adv.get("severity") or "medium").lower()
        cwes_list = adv.get("cwes", []) or []
        vulns_list = adv.get("vulnerabilities", []) or []
        refs_list = adv.get("references", []) or []
        rec: CandidateRecord = {
            "source": "ghsa",
            "source_id": adv_id,
            "fetched_at": now_iso(),
            "title": adv.get("summary") or adv_id,
            "description": desc,
            "severity": sev,
            "cwe": [w.get("cwe_id", "") for w in cwes_list if isinstance(w, dict)],
            "languages": [],
            "frameworks": [
                v.get("package", {}).get("ecosystem", "")
                for v in vulns_list
                if isinstance(v, dict)
            ],
            "references": [
                r if isinstance(r, str) else r.get("url", "") for r in refs_list
            ],
            "raw": adv,
            "confidence": 0.85,
            "proactive": False,
        }
        records.append(rec)
        seen.add(adv_id)
        state.setdefault("processed_ids", []).append(adv_id)
    state["last_successful_fetch"] = now_iso()
    _cap_processed(state)
    return records, state


def _nvd_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    from datetime import datetime, timedelta, timezone

    since = datetime.now(timezone.utc) - timedelta(days=2)
    url = (
        f"https://services.nvd.nist.gov/rest/json/cves/2.0?"
        f"pubStartDate={since.strftime('%Y-%m-%dT00:00:00.000')}&"
        f"pubEndDate={datetime.now(timezone.utc).strftime('%Y-%m-%dT00:00:00.000')}"
    )
    data = http_get_json(url)
    if not data:
        return [], state
    state["last_run"] = now_iso()
    records: list[CandidateRecord] = []
    seen = set(state.get("processed_ids", []))
    for entry in data.get("vulnerabilities", []):
        cve = entry.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id or cve_id in seen:
            continue
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        if not _is_fintech_relevant(desc):
            seen.add(cve_id)
            state.setdefault("processed_ids", []).append(cve_id)
            continue
        score = 5.0
        for variant in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metrics = cve.get("metrics", {}).get(variant, [])
            if metrics:
                score = metrics[0].get("cvssData", {}).get("baseScore", 5.0)
                break
        sev = (
            "critical"
            if score >= 9
            else "high"
            if score >= 7
            else "medium"
            if score >= 4
            else "low"
        )
        cwes: list[str] = []
        for w in cve.get("weaknesses", []):
            for d in w.get("description", []):
                if d.get("value", "").startswith("CWE-"):
                    cwes.append(d["value"])
        rec: CandidateRecord = {
            "source": "nvd",
            "source_id": cve_id,
            "fetched_at": now_iso(),
            "title": cve_id,
            "description": desc,
            "severity": sev,
            "cwe": list(set(cwes)),
            "languages": [],
            "frameworks": [],
            "references": [r.get("url", "") for r in cve.get("references", [])],
            "raw": cve,
            "confidence": 0.80,
            "proactive": False,
        }
        records.append(rec)
        seen.add(cve_id)
        state.setdefault("processed_ids", []).append(cve_id)
    state["last_successful_fetch"] = now_iso()
    _cap_processed(state)
    return records, state


def _osv_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    """OSV.dev's /v1/query endpoint requires POST with a specific package.
    There is no list-recent endpoint; instead we query a curated list of
    fintech-relevant packages on each run and pull their latest vulns. The
    package list is biased toward frameworks Preston-Check actually targets;
    expand it to broaden coverage."""
    import json as _json
    import urllib.request as _ur

    fintech_packages = [
        ("Maven", "org.springframework:spring-core"),
        ("Maven", "org.springframework.boot:spring-boot"),
        ("Maven", "org.springframework.security:spring-security-core"),
        ("Maven", "com.fasterxml.jackson.core:jackson-databind"),
        ("npm", "express"),
        ("npm", "next"),
        ("npm", "react"),
        ("npm", "stripe"),
        ("npm", "ethers"),
        ("npm", "web3"),
        ("PyPI", "django"),
        ("PyPI", "fastapi"),
        ("PyPI", "stripe"),
        ("PyPI", "cryptography"),
        ("Go", "github.com/gin-gonic/gin"),
        ("Go", "github.com/gorilla/mux"),
        ("RubyGems", "rails"),
        ("crates.io", "openssl"),
        ("crates.io", "ring"),
    ]

    records: list[CandidateRecord] = []
    seen = set(state.get("processed_ids", []))
    state["last_run"] = now_iso()
    any_success = False

    for ecosystem, package in fintech_packages:
        body = _json.dumps({"package": {"ecosystem": ecosystem, "name": package}}).encode("utf-8")
        req = _ur.Request(
            "https://api.osv.dev/v1/query",
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "preston-check-ingest/1.0",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with _ur.urlopen(req, timeout=30) as resp:
                data = _json.loads(resp.read())
            any_success = True
        except Exception as exc:
            print(
                f"[ingest_sources] osv query failed for {ecosystem}/{package}: {exc}",
                file=sys.stderr,
            )
            continue

        for vuln in data.get("vulns", [])[:25]:
            vid = vuln.get("id")
            if not vid or vid in seen:
                continue
            summary = vuln.get("summary", "") or (vuln.get("details", "") or "")[:200]
            if not _is_fintech_relevant(summary + " " + (vuln.get("details", "") or "")):
                seen.add(vid)
                state.setdefault("processed_ids", []).append(vid)
                continue
            refs_list = vuln.get("references", []) or []
            rec: CandidateRecord = {
                "source": "osv",
                "source_id": vid,
                "fetched_at": now_iso(),
                "title": summary or vid,
                "description": vuln.get("details", "") or summary,
                "severity": "medium",
                "cwe": [],
                "languages": [],
                "frameworks": [f"{ecosystem}:{package}"],
                "references": [
                    r if isinstance(r, str) else r.get("url", "") for r in refs_list
                ],
                "raw": vuln,
                "confidence": 0.75,
                "proactive": False,
            }
            records.append(rec)
            seen.add(vid)
            state.setdefault("processed_ids", []).append(vid)

    if any_success:
        state["last_successful_fetch"] = now_iso()
    _cap_processed(state)
    return records, state


def _github_trending_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    import urllib.parse as _up

    queries = [
        "topic:exploit topic:poc",
        "topic:vulnerability topic:rce",
        "CVE in:name",
        "0day in:description",
    ]
    records: list[CandidateRecord] = []
    seen = set(state.get("processed_ids", []))
    state["last_run"] = now_iso()
    any_success = False
    for q in queries:
        encoded_q = _up.quote(q)
        url = f"https://api.github.com/search/repositories?q={encoded_q}&sort=updated&per_page=30"
        data = http_get_json(url, headers={"Accept": "application/vnd.github+json"})
        if not data:
            continue
        any_success = True
        for item in data.get("items", [])[:30]:
            repo_id = f"github:{item.get('full_name')}"
            if repo_id in seen:
                continue
            desc = item.get("description") or ""
            if not _is_fintech_relevant(desc + " " + (item.get("name") or "")):
                seen.add(repo_id)
                state.setdefault("processed_ids", []).append(repo_id)
                continue
            cve_match = re.search(r"CVE-\d{4}-\d{4,7}", (item.get("name") or "") + " " + desc)
            rec: CandidateRecord = {
                "source": "github_trending",
                "source_id": repo_id,
                "fetched_at": now_iso(),
                "title": item.get("name") or repo_id,
                "description": desc,
                "severity": "high",
                "cwe": _cwes_from_str(desc),
                "languages": [item.get("language") or ""],
                "frameworks": item.get("topics", []) or [],
                "references": [item.get("html_url", "")],
                "raw": {
                    "stars": item.get("stargazers_count"),
                    "topics": item.get("topics"),
                    "linked_cve": cve_match.group(0) if cve_match else None,
                },
                "confidence": 0.55,
                "proactive": True,
            }
            records.append(rec)
            seen.add(repo_id)
            state.setdefault("processed_ids", []).append(repo_id)
    if any_success:
        state["last_successful_fetch"] = now_iso()
    _cap_processed(state)
    return records, state


THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"


def _abuse_ch_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    """ThreatFox recent IOCs.

    The old export URL (threatfox.abuse.ch/export/json/recent/) returns HTTP 410 Gone and
    abuse.ch now requires a free Auth-Key (https://auth.abuse.ch/). Until ABUSECH_AUTH_KEY is
    set the source says so and does nothing, instead of hitting a dead endpoint every hour
    while the run reports success, which is what happened from 2026-10-21.
    """
    import os as _os

    key = _os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    state = {**state, "last_run": now_iso()}
    if not key:
        state["status"] = ("skipped — ABUSECH_AUTH_KEY not configured (the ThreatFox export URL was retired "
                           "and returns HTTP 410; a free key is issued at https://auth.abuse.ch/)")
        return [], state
    state.pop("status", None)

    req = urllib.request.Request(
        THREATFOX_API,
        data=json.dumps({"query": "get_iocs", "days": 1}).encode("utf-8"),
        headers={"Auth-Key": key, "Content-Type": "application/json", "User-Agent": USER_AGENT},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            data = json.loads(resp.read() or b"null")
    except Exception as exc:  # noqa: BLE001 — any failure is recorded, never swallowed
        if isinstance(exc, urllib.error.HTTPError):
            exc.close()
        # http.client's ValueError for a malformed header echoes the header value, key included.
        detail = "ValueError (request could not be built)" if type(exc) is ValueError else str(exc)
        print(f"[abuse_ch] ThreatFox API failed: {detail}", file=sys.stderr)
        note_fetch(False, f"{THREATFOX_API}: {detail}")
        return [], state
    if not isinstance(data, dict) or data.get("query_status") != "ok":
        status = data.get("query_status") if isinstance(data, dict) else type(data).__name__
        print(f"[abuse_ch] ThreatFox API refused the query: {status}", file=sys.stderr)
        note_fetch(False, f"{THREATFOX_API}: query_status={status}")
        return [], state
    note_fetch(True)

    records: list[CandidateRecord] = []
    seen = set(state.get("processed_ids", []))
    items = data.get("data") or []
    for entry in items[:200]:
        if not isinstance(entry, dict):
            continue
        eid = f"threatfox:{entry.get('id', entry.get('ioc', ''))}"
        if eid in seen:
            continue
        desc = entry.get("threat_type_desc") or entry.get("threat_type") or entry.get("malware_printable", "") or ""
        rec: CandidateRecord = {
            "source": "abuse_ch",
            "source_id": eid,
            "fetched_at": now_iso(),
            "title": f"ThreatFox: {entry.get('malware_printable', 'unknown')}",
            "description": desc,
            "severity": "high",
            "cwe": [],
            "languages": [],
            "frameworks": [entry.get("malware_alias", "") or ""],
            "references": [entry.get("reference", "")] if entry.get("reference") else [],
            "raw": entry,
            "confidence": 0.50,
            "proactive": True,
        }
        records.append(rec)
        seen.add(eid)
        state.setdefault("processed_ids", []).append(eid)
    state["last_successful_fetch"] = now_iso()
    _cap_processed(state)
    return records, state


def _reddit_get_token(client_id: str, client_secret: str) -> str | None:
    """Exchange client credentials for a bearer token via Reddit OAuth.

    Reddit blocks raw JSON API requests from cloud/AWS IPs since 2023.
    The client_credentials grant bypasses this because it authenticates
    the registered app rather than a user session — OAuth requests are
    served from oauth.reddit.com which does not IP-block cloud ranges.

    Register a 'script' type app at https://www.reddit.com/prefs/apps.
    """
    import base64 as _b64
    import urllib.request as _req

    creds = _b64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
    request = _req.Request(
        "https://www.reddit.com/api/v1/access_token",
        data=b"grant_type=client_credentials",
        headers={
            "Authorization": f"Basic {creds}",
            "User-Agent": "preston-check-ingest/1.0 (+https://preston-check.com)",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    try:
        with _req.urlopen(request, timeout=20) as resp:
            data = json.loads(resp.read())
        return data.get("access_token")
    except Exception as exc:
        print(f"[reddit] OAuth token request failed: {exc}", file=sys.stderr)
        return None


def _reddit_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    """Security-focused Reddit ingest via OAuth client_credentials grant.

    Uses oauth.reddit.com (not www.reddit.com) so requests succeed from
    GitHub Actions / AWS IPs. Requires REDDIT_CLIENT_ID and
    REDDIT_CLIENT_SECRET — register a 'script' app at
    https://www.reddit.com/prefs/apps to obtain them.
    """
    import os as _os

    state["last_run"] = now_iso()
    client_id = _os.environ.get("REDDIT_CLIENT_ID", "")
    client_secret = _os.environ.get("REDDIT_CLIENT_SECRET", "")
    if not client_id or not client_secret:
        state["status"] = "skipped — REDDIT_CLIENT_ID / REDDIT_CLIENT_SECRET not configured"
        return [], state

    token = _reddit_get_token(client_id, client_secret)
    if not token:
        state["status"] = "error — OAuth token request failed"
        return [], state

    auth_headers = {
        "Authorization": f"bearer {token}",
        "User-Agent": "preston-check-ingest/1.0 (+https://preston-check.com)",
    }

    # Security-focused subreddits — global coverage across research,
    # vulnerability disclosure, malware, red team, and CTF communities.
    subs = [
        "netsec", "AskNetsec", "redteamsec", "Malware",
        "cybersecurity", "hacking", "ReverseEngineering",
        "netsecstudents", "blueteamsec", "pwned",
        "CTF", "bugbounty", "disclosures",
    ]

    records: list[CandidateRecord] = []
    seen = set(state.get("processed_ids", []))
    any_success = False

    for sub in subs:
        url = f"https://oauth.reddit.com/r/{sub}/new.json?limit=50"
        data = http_get_json(url, headers=auth_headers)
        if not data:
            continue
        any_success = True
        for child in data.get("data", {}).get("children", []):
            post = child.get("data", {})
            pid = f"reddit:{post.get('id')}"
            if pid in seen:
                continue
            title = post.get("title", "")
            body = post.get("selftext", "")
            if not _is_fintech_relevant(title + " " + body):
                seen.add(pid)
                state.setdefault("processed_ids", []).append(pid)
                continue
            cve_match = re.search(r"CVE-\d{4}-\d{4,7}", title + " " + body)
            rec: CandidateRecord = {
                "source": "reddit",
                "source_id": pid,
                "fetched_at": now_iso(),
                "title": title,
                "description": body[:1500],
                "severity": "medium",
                "cwe": _cwes_from_str(title + " " + body),
                "languages": [],
                "frameworks": [sub],
                "references": [f"https://reddit.com{post.get('permalink', '')}"],
                "raw": {
                    "subreddit": sub,
                    "score": post.get("score"),
                    "num_comments": post.get("num_comments"),
                    "linked_cve": cve_match.group(0) if cve_match else None,
                },
                "confidence": 0.40,
                "proactive": True,
            }
            records.append(rec)
            seen.add(pid)
            state.setdefault("processed_ids", []).append(pid)

    if any_success:
        state["last_successful_fetch"] = now_iso()
    _cap_processed(state)
    return records, state


def _mastodon_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    """infosec.exchange's tag-timeline endpoint requires authentication as of
    2024. To activate, create a Mastodon application at
    https://infosec.exchange/settings/applications and set MASTODON_TOKEN as a
    repo secret. Without the token, we skip rather than fail."""
    import os as _os

    state["last_run"] = now_iso()
    token = _os.environ.get("MASTODON_TOKEN", "")
    if not token:
        state["status"] = "skipped — MASTODON_TOKEN not configured"
        return [], state

    url = "https://infosec.exchange/api/v1/timelines/tag/infosec?limit=40"
    data = http_get_json(url, headers={"Authorization": f"Bearer {token}"})
    if not data:
        return [], state
    records: list[CandidateRecord] = []
    seen = set(state.get("processed_ids", []))
    for status in data if isinstance(data, list) else []:
        sid = f"mastodon:{status.get('id')}"
        if sid in seen:
            continue
        content = re.sub(r"<[^>]+>", " ", status.get("content", ""))
        content = html.unescape(content)
        if not _is_fintech_relevant(content):
            seen.add(sid)
            state.setdefault("processed_ids", []).append(sid)
            continue
        cve_match = re.search(r"CVE-\d{4}-\d{4,7}", content)
        rec: CandidateRecord = {
            "source": "mastodon",
            "source_id": sid,
            "fetched_at": now_iso(),
            "title": (content[:120] + "...") if len(content) > 120 else content,
            "description": content[:1500],
            "severity": "medium",
            "cwe": _cwes_from_str(content),
            "languages": [],
            "frameworks": [t.get("name", "") for t in status.get("tags", [])],
            "references": [status.get("url", "")] if status.get("url") else [],
            "raw": {
                "reblogs": status.get("reblogs_count"),
                "favourites": status.get("favourites_count"),
                "linked_cve": cve_match.group(0) if cve_match else None,
            },
            "confidence": 0.45,
            "proactive": True,
        }
        records.append(rec)
        seen.add(sid)
        state.setdefault("processed_ids", []).append(sid)
    state["last_successful_fetch"] = now_iso()
    _cap_processed(state)
    return records, state


def _mailing_list_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    url = "https://www.openwall.com/lists/oss-security/"
    body = http_get_text(url)
    if not body:
        return [], state
    state["last_run"] = now_iso()
    records: list[CandidateRecord] = []
    seen = set(state.get("processed_ids", []))
    pattern = re.compile(
        r'<a href="(\d{4}/\d{2}/\d{2}/\d+)">([^<]+)</a>',
        re.MULTILINE,
    )
    for match in pattern.finditer(body):
        link = match.group(1)
        title = html.unescape(match.group(2))
        mid = f"oss-security:{link}"
        if mid in seen:
            continue
        if not _is_fintech_relevant(title):
            seen.add(mid)
            state.setdefault("processed_ids", []).append(mid)
            continue
        cve_match = re.search(r"CVE-\d{4}-\d{4,7}", title)
        rec: CandidateRecord = {
            "source": "mailing_list",
            "source_id": mid,
            "fetched_at": now_iso(),
            "title": title,
            "description": title,
            "severity": "medium",
            "cwe": [],
            "languages": [],
            "frameworks": ["oss-security"],
            "references": [f"https://www.openwall.com/lists/oss-security/{link}"],
            "raw": {"link": link, "linked_cve": cve_match.group(0) if cve_match else None},
            "confidence": 0.65,
            "proactive": True,
        }
        records.append(rec)
        seen.add(mid)
        state.setdefault("processed_ids", []).append(mid)
    state["last_successful_fetch"] = now_iso()
    _cap_processed(state)
    return records, state


def _conference_zdi_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    url = "https://www.zerodayinitiative.com/rss/published/"
    body = http_get_text(url)
    if not body:
        return [], state
    state["last_run"] = now_iso()
    records: list[CandidateRecord] = []
    seen = set(state.get("processed_ids", []))
    item_pattern = re.compile(
        r"<item>(.*?)</item>",
        re.DOTALL | re.IGNORECASE,
    )
    title_pattern = re.compile(r"<title>(.*?)</title>", re.DOTALL | re.IGNORECASE)
    link_pattern = re.compile(r"<link>(.*?)</link>", re.DOTALL | re.IGNORECASE)
    desc_pattern = re.compile(
        r"<description>(.*?)</description>",
        re.DOTALL | re.IGNORECASE,
    )
    for item_match in item_pattern.finditer(body):
        item_xml = item_match.group(1)
        tm = title_pattern.search(item_xml)
        lm = link_pattern.search(item_xml)
        dm = desc_pattern.search(item_xml)
        title = html.unescape((tm.group(1) if tm else "").strip())
        link = (lm.group(1) if lm else "").strip()
        desc = html.unescape(re.sub(r"<[^>]+>", " ", dm.group(1) if dm else ""))
        if not link:
            continue
        rid = f"zdi:{link}"
        if rid in seen:
            continue
        if not _is_fintech_relevant(title + " " + desc):
            seen.add(rid)
            state.setdefault("processed_ids", []).append(rid)
            continue
        rec: CandidateRecord = {
            "source": "conference_zdi",
            "source_id": rid,
            "fetched_at": now_iso(),
            "title": title,
            "description": desc[:1500],
            "severity": "high",
            "cwe": _cwes_from_str(desc),
            "languages": [],
            "frameworks": ["zdi"],
            "references": [link],
            "raw": {"link": link},
            "confidence": 0.70,
            "proactive": True,
        }
        records.append(rec)
        seen.add(rid)
        state.setdefault("processed_ids", []).append(rid)
    state["last_successful_fetch"] = now_iso()
    _cap_processed(state)
    return records, state


_NEWSLETTER_EXTRACT_PROMPT = """You are a security analyst extracting actionable threat intelligence from a newsletter or report.

Identify security vulnerabilities, fraud patterns, or attack techniques that could be DETECTED THROUGH STATIC CODE ANALYSIS of a fintech or payments application. For each finding output a JSON record. Only include findings that have a clear code manifestation (e.g. a missing check, an unsafe API call, a dangerous pattern). Skip general business trends, statistics, executive commentary, and anything that cannot be detected by grep or AST analysis.

Output ONLY this JSON — no prose, no markdown fences:
{
  "candidates": [
    {
      "title": "short descriptive name under 80 chars",
      "description": "what the vulnerability or fraud pattern is and how it appears in application code (2-4 sentences)",
      "severity": "critical|high|medium|low",
      "cwe": ["CWE-XX"],
      "languages": ["python", "java", "javascript"],
      "frameworks": ["stripe", "express", "spring", "django"]
    }
  ]
}

If no actionable code findings exist, return {"candidates": []}.

Newsletter content:
"""


def _strip_html(text: str) -> str:
    text = re.sub(r"<style[^>]*>.*?</style>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<script[^>]*>.*?</script>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"\s{3,}", "\n\n", text).strip()


def _parse_email_text(raw_bytes: bytes) -> str:
    import email as _email
    import email.policy as _policy

    msg = _email.message_from_bytes(raw_bytes, policy=_policy.default)
    parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain":
                try:
                    parts.append(part.get_content())
                except Exception:
                    pass
            elif ct == "text/html" and not parts:
                try:
                    parts.append(_strip_html(part.get_content()))
                except Exception:
                    pass
    else:
        ct = msg.get_content_type()
        try:
            body = msg.get_content()
            parts.append(body if ct == "text/plain" else _strip_html(body))
        except Exception:
            pass
    return "\n\n".join(p for p in parts if p.strip())[:8000]


def _newsletter_llm_extract(text: str, api_key: str, source_hint: str) -> list[dict]:
    import json as _json
    import urllib.error as _ue
    import urllib.request as _ur

    body = _json.dumps({
        "model": "claude-haiku-4-5-20251001",
        "max_tokens": 2048,
        "system": _NEWSLETTER_EXTRACT_PROMPT,
        "messages": [{"role": "user", "content": f"Source: {source_hint}\n\n{text}"}],
    }).encode("utf-8")
    req = _ur.Request(
        "https://api.anthropic.com/v1/messages",
        data=body,
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        },
    )
    try:
        with _ur.urlopen(req, timeout=60) as resp:
            data = _json.loads(resp.read())
    except (_ue.URLError, _ue.HTTPError, TimeoutError) as exc:
        print(f"[newsletter] LLM extract failed: {exc}", file=sys.stderr)
        return []
    raw = "\n".join(
        b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"
    ).strip()
    raw = re.sub(r"^```json\s*", "", raw)
    raw = re.sub(r"\s*```$", "", raw)
    try:
        return _json.loads(raw).get("candidates", [])
    except Exception:
        return []


def _newsletter_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    """Poll s3://preston-check-inbound-mail/newsletters/ for new emails,
    parse each RFC 2822 message, and use the Anthropic API to extract
    structured threat-intelligence candidates.

    Required secrets / env vars:
      NEWSLETTER_AWS_KEY_ID      — IAM access key with s3:ListObjectsV2 +
      NEWSLETTER_AWS_SECRET         s3:GetObject on the newsletters/ prefix
      ANTHROPIC_API_KEY          — already present in the ingest workflow

    SES receipt rule setup (one-time operator action):
      Add rule 'newsletters-to-s3' to rule set INBOUND_MAIL:
        recipients: newsletters@preston-check.com
        action: S3(Bucket=preston-check-inbound-mail, ObjectKeyPrefix=newsletters/)
      Then subscribe desired newsletters to newsletters@preston-check.com.
    """
    import os as _os

    aws_key = _os.environ.get("NEWSLETTER_AWS_KEY_ID", "")
    aws_secret = _os.environ.get("NEWSLETTER_AWS_SECRET", "")
    anthropic_key = _os.environ.get("ANTHROPIC_API_KEY", "")

    new_state = {**state, "last_run": now_iso()}

    if not aws_key or not aws_secret:
        new_state["status"] = "skipped — NEWSLETTER_AWS_KEY_ID / NEWSLETTER_AWS_SECRET not configured"
        return [], new_state

    try:
        import boto3 as _boto3
    except ImportError:
        print("[newsletter] boto3 not installed — skipping", file=sys.stderr)
        return [], new_state

    s3 = _boto3.client(
        "s3",
        aws_access_key_id=aws_key,
        aws_secret_access_key=aws_secret,
        region_name="us-east-1",
    )

    bucket = "preston-check-inbound-mail"
    prefix = "newsletters/"

    try:
        paginator = s3.get_paginator("list_objects_v2")
        pages = paginator.paginate(Bucket=bucket, Prefix=prefix)
        objects = [obj for page in pages for obj in page.get("Contents", [])]
        note_fetch(True)
    except Exception as exc:
        # Previously this printed to stderr, returned nothing and refreshed
        # last_successful_fetch, so a dead bucket looked like an empty inbox. The AWS
        # account behind it went inactive in December 2026 and nothing said so.
        print(f"[newsletter] S3 list failed: {exc}", file=sys.stderr)
        note_fetch(False, f"s3://{bucket}/{prefix}: {exc}")
        return [], state

    processed = set(state.get("processed_ids", []))
    records: list[CandidateRecord] = []
    new_processed = list(processed)

    for obj in sorted(objects, key=lambda o: o.get("LastModified", ""), reverse=True)[:50]:
        key = obj["Key"]
        if key in processed or key == prefix:
            continue
        try:
            raw = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        except Exception as exc:
            print(f"[newsletter] S3 get failed {key}: {exc}", file=sys.stderr)
            new_processed.append(key)
            continue

        text = _parse_email_text(raw)
        new_processed.append(key)

        if not anthropic_key or len(text) < 150:
            continue

        sender = key.split("/")[-1]
        candidates = _newsletter_llm_extract(text, anthropic_key, sender)

        for idx, c in enumerate(candidates):
            if not isinstance(c, dict) or not c.get("title"):
                continue
            nid = f"newsletter:{key}:{idx}"
            rec: CandidateRecord = {
                "source": "newsletter",
                "source_id": nid,
                "fetched_at": now_iso(),
                "title": str(c.get("title", ""))[:80],
                "description": str(c.get("description", ""))[:1500],
                "severity": c.get("severity", "medium") if c.get("severity") in ("critical", "high", "medium", "low") else "medium",
                "cwe": [x for x in c.get("cwe", []) if isinstance(x, str) and x.startswith("CWE-")],
                "languages": [x for x in c.get("languages", []) if isinstance(x, str)],
                "frameworks": [x for x in c.get("frameworks", []) if isinstance(x, str)],
                "references": [],
                "raw": {"s3_key": key},
                "confidence": 0.60,
                "proactive": True,
            }
            records.append(rec)

    new_state["processed_ids"] = new_processed[-5000:]
    new_state["last_successful_fetch"] = now_iso()
    new_state["stats"] = {
        "total_fetched": state.get("stats", {}).get("total_fetched", 0) + len(objects),
        "total_relevant": state.get("stats", {}).get("total_relevant", 0) + len(records),
    }
    return records, new_state


def _partner_feed_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    """Stub for tier-3 commercial partner feed (Flashpoint, Recorded
    Future, Intel 471, KELA, Cybersixgill, AlienVault OTX, etc.).

    When the operator picks a vendor, this function gets replaced with
    a real implementation. The interface stays stable — caller doesn't
    care which vendor produced the records as long as the schema
    matches.
    """
    state["last_run"] = now_iso()
    state["partner_status"] = "no vendor configured; tier-3 stub returns empty"
    return [], state


_RSS_FEEDS: list[tuple[str, str]] = [
    # Security news & analysis
    ("krebs", "https://krebsonsecurity.com/feed/"),
    ("tldrsec", "https://rss.beehiiv.com/feeds/xgTKUmMmUm.xml"),
    ("darkreading", "https://www.darkreading.com/rss.xml"),
    ("bleepingcomputer", "https://www.bleepingcomputer.com/feed/"),
    ("securityweek", "https://feeds.feedburner.com/Securityweek"),
    ("riskybiz", "https://news.risky.biz/rss/"),
    ("helpnetsecurity", "https://www.helpnetsecurity.com/feed/"),
    ("thehackernews", "https://feeds.feedburner.com/TheHackersNews"),
    ("schneier", "https://www.schneier.com/feed/atom/"),
    ("sans_isc", "https://isc.sans.edu/rssfeed.xml"),
    ("infosecurity_mag", "https://www.infosecurity-magazine.com/rss/news/"),
    ("cyberscoop", "https://www.cyberscoop.com/feed/"),
    ("security_magazine", "https://www.securitymagazine.com/rss/topic/2236-cyber-security"),
    # Threat-intel vendor research
    ("unit42", "https://unit42.paloaltonetworks.com/feed/"),
    ("crowdstrike", "https://www.crowdstrike.com/blog/feed/"),
    ("mandiant", "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/"),
    ("securelist", "https://securelist.com/feed/"),
    ("sentinelone", "https://www.sentinelone.com/blog/feed/"),
    ("talos", "https://blog.talosintelligence.com/rss/"),
    ("trailofbits", "https://blog.trailofbits.com/feed/"),
    ("redcanary", "https://redcanary.com/blog/feed/"),
    ("huntress", "https://www.huntress.com/blog/rss.xml"),
    # Major platform security blogs
    ("microsoft_security", "https://www.microsoft.com/en-us/security/blog/feed/"),
    ("google_security", "https://feeds.feedburner.com/GoogleOnlineSecurityBlog"),
    ("aws_security", "https://aws.amazon.com/blogs/security/feed/"),
    ("cisco_security", "https://blogs.cisco.com/security/feed"),
    ("project_zero", "https://googleprojectzero.blogspot.com/feeds/posts/default"),
    # More vendor research
    ("checkpoint", "https://research.checkpoint.com/feed/"),
    ("malwarebytes", "https://blog.malwarebytes.com/feed/"),
    ("welivesecurity", "https://www.welivesecurity.com/feed/"),
    ("tenable", "https://www.tenable.com/blog/feed"),
    ("qualys", "https://blog.qualys.com/feed"),
    ("elastic_security", "https://www.elastic.co/security-labs/rss/feed.xml"),
    ("varonis", "https://www.varonis.com/blog/rss.xml"),
    ("portswigger", "https://portswigger.net/blog/rss"),
    ("portswigger_research", "https://portswigger.net/research/rss"),
    # Government / CERT
    ("ncsc_uk", "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml"),
    # Payments, fraud & fintech
    ("fintechbizweekly", "https://fintechbusinessweekly.substack.com/feed"),
    ("paymentsdive", "https://www.paymentsdive.com/feeds/news/"),
    ("bankinfosecurity", "https://www.bankinfosecurity.com/rss-feeds"),
    ("databreachtoday", "https://www.databreachtoday.com/rss-feeds"),
    ("sift", "https://www.sift.com/blog/rss"),
    ("finextra_security", "https://www.finextra.com/rss/channel.aspx?channel=security"),
    # Developer / supply chain security
    ("sysdig", "https://sysdig.com/blog/feed/"),
    ("halborn_2", "https://halborn.com/blog/feed/"),
    ("securityboulevard", "https://securityboulevard.com/feed/"),
    ("scamsniffer", "https://scamsniffer.substack.com/feed"),
    ("threatmark", "https://www.threatmark.com/blog/rss.xml"),
    ("theblock", "https://www.theblock.co/rss"),
    ("intel471_2", "https://intel471.com/blog/feed/"),
    ("trezor_blog_2", "https://blog.trezor.io/rss"),
    ("paloalto_general", "https://www.paloaltonetworks.com/blog/rss/"),
    ("troy_hunt", "https://feeds.feedburner.com/TroyHunt"),
    ("financialcrimeacademy", "https://financialcrimeacademy.org/feed/"),
    ("vectra", "https://www.vectra.ai/blog/rss.xml"),
    ("blog_0patch", "https://blog.0patch.com/feeds/posts/default"),
    ("fca_org", "https://www.fca.org.uk/news/rss.xml"),
    ("xakep_ru", "https://xakep.ru/feed/"),
    ("seqrite", "https://www.seqrite.com/blog/feed/"),
    ("ieeexplore_ieee", "https://ieeexplore.ieee.org/rss/TOC36.XML"),
    ("de_fi_shield_2", "https://de.fi/blog/rss"),
    ("kela_cyber_2", "https://ke-la.com/feed/"),
    ("socradar_2", "https://socradar.io/feed/"),
    ("chainalysis_2", "https://www.chainalysis.com/blog/feed/"),
    ("peckshield_2", "https://peckshield.medium.com/feed"),
    ("slowmist_2", "https://slowmist.medium.com/feed"),
    ("it_daily_de", "https://www.it-daily.net/feed"),
    ("nsfocus", "https://nsfocusglobal.com/feed/"),
    ("graham_cluley", "https://grahamcluley.com/feed/"),
    ("imperva", "https://www.imperva.com/blog/feed/"),
    ("clearsky", "https://www.clearskysec.com/feed/"),
    ("compass_security", "https://blog.compass-security.com/feed/"),
    ("heise_security", "https://www.heise.de/security/news/news-atom.xml"),
    ("threatbook", "https://threatbook.io/blog/rss.xml"),
    ("k7_labs", "https://labs.k7computing.com/index.php/feed/"),
    ("quickheal_labs", "https://blogs.quickheal.com/feed/"),
    ("sekoia", "https://blog.sekoia.io/feed/"),
    ("vuldb", "https://vuldb.com/?rss.recent"),
    ("kaspersky_threats", "https://www.kaspersky.com/blog/category/threats/feed/"),
    ("ahnlab_asec", "https://asec.ahnlab.com/en/feed/"),
    ("cert_se", "https://www.cert.se/feed/"),
    ("ncsc_uk_guidance", "https://www.ncsc.gov.uk/api/1/services/v1/guidance-rss-feed.xml"),
    ("semgrep", "https://semgrep.dev/blog/rss"),
    ("exploitdb", "https://www.exploit-db.com/rss.xml"),
    ("fourofourmedia", "https://www.404media.co/rss/"),
    ("ars_security", "https://arstechnica.com/security/feed/"),
    ("wired_security", "https://www.wired.com/feed/category/security/latest/rss"),
    ("the_record", "https://therecord.media/feed/"),
    ("openssf", "https://openssf.org/feed/"),
    ("adversa_ai", "https://adversa.ai/feed/"),
    ("bishopfox", "https://bishopfox.com/blog/feed"),
    ("domaintools", "https://www.domaintools.com/resources/blog/rss.xml"),
    ("dfir_report", "https://thedfirreport.com/feed/"),
    ("security_stackexchange", "https://security.stackexchange.com/feeds"),
    ("github_2", "https://github.blog/tag/vulnerability/feed/"),
    ("github", "https://github.blog/security/feed/"),
    ("eba_europa", "https://www.eba.europa.eu/rss.xml"),
    ("cisa", "https://www.cisa.gov/uscert/ncas/current-activity.xml"),
    ("cert", "https://www.cert.pl/en/feed/"),
    ("fintech", "https://www.fintech.finance/feed/"),
    ("starlabs", "https://starlabs.sg/blog/index.xml"),
    ("darktrace", "https://www.darktrace.com/blog/rss.xml"),
    ("cybereason", "https://www.cybereason.com/blog/rss.xml"),
    ("github_blog", "https://github.blog/feed/"),
    ("snyk", "https://snyk.io/blog/feed/"),
    # Cloud security
    ("cloudsecurityalliance", "https://cloudsecurityalliance.org/blog/feed/"),
    # Research & academic
    ("arxiv_security", "https://arxiv.org/rss/cs.CR"),
    # Blockchain security audit firms (verified working URLs)
    ("halborn", "https://www.halborn.com/blog/feed/"),
    ("ottersec", "https://osec.io/rss.xml"),
    ("certik_research", "https://certik.io/blog/rss"),
    ("kudelski_security", "https://research.kudelskisecurity.com/feed/"),
    # DeFi hack tracking & on-chain intelligence
    ("immunefi", "https://immunefi.com/blog/feed/"),
    ("certik_medium", "https://medium.com/feed/certik"),
    ("oak_security", "https://medium.com/feed/oak-security"),
    # Blockchain analytics
    ("chainalysis", "https://www.chainalysis.com/blog/rss"),
    # Blockchain ecosystem
    ("ethereum_foundation", "https://blog.ethereum.org/feed.xml"),
    ("bitcoin_magazine", "https://bitcoinmagazine.com/.rss/full/"),
    ("cointelegraph", "https://cointelegraph.com/rss"),
    ("coindesk", "https://www.coindesk.com/arc/outboundfeeds/rss/"),
    ("bitcoin_org", "https://bitcoin.org/en/rss/blog.xml"),
    ("decrypt", "https://decrypt.co/feed"),
    # Audit competition platforms
    # Hardware wallet & key management (verified)
    ("trezor_blog", "https://blog.trezor.io/feed/"),
    ("venafi", "https://venafi.com/feed/"),
    ("keyfactor", "https://www.keyfactor.com/feed/"),
    ("digicert_blog", "https://www.digicert.com/blog/feed/"),
    ("letsencrypt", "https://letsencrypt.org/feed.xml"),
    # Cryptography standards & research
    ("nist_news", "https://www.nist.gov/news-events/news/rss.xml"),
    ("cryptography_se", "https://crypto.stackexchange.com/feeds"),
    ("cryptography_dispatcher", "https://blog.cryptographyengineering.com/feed/"),
    # Dark web intelligence — monitors underground markets & hack kit sales
    ("socradar", "https://socradar.io/blog/feed/"),
    ("intel471", "https://intel471.com/blog/feed"),
    ("flashpoint", "https://www.flashpoint.io/blog/feed/"),
    ("recorded_future", "https://www.recordedfuture.com/feed"),
    ("hudson_rock", "https://www.infostealers.com/feed/"),
    ("flare_io", "https://flare.io/learn/resources/blog/feed/"),
    ("kela_cyber", "https://ke-la.com/blog/feed/"),
    # Crypto-specific threat trackers
    ("de_fi_shield", "https://de.fi/blog/feed"),
    # Malware analysis & sandbox intelligence (infostealers targeting crypto)
    ("virustotal_blog", "https://blog.virustotal.com/feeds/posts/default"),
    # Crypto community & DeFi security research
    ("coinmonks", "https://medium.com/feed/coinmonks"),
    ("mycrypto_blog", "https://medium.com/feed/mycrypto"),
    ("defi_security", "https://medium.com/defi-security/feed"),
    ("chainalysis_blog", "https://blog.chainalysis.com/feed"),
    # --- Added 2026-12-11, each probed live and fresh before it was listed (docs/pipeline-reliability.md) ---
    # Attack technique frameworks and detection content: what attackers do and how defenders catch it
    ("mitre_attack", "https://github.com/mitre-attack/attack-stix-data/releases.atom"),
    ("sigma_rules", "https://github.com/SigmaHQ/sigma/commits/master.atom"),
    ("nuclei_templates", "https://github.com/projectdiscovery/nuclei-templates/releases.atom"),
    ("metasploit", "https://github.com/rapid7/metasploit-framework/releases.atom"),
    ("atomic_red_team", "https://github.com/redcanaryco/atomic-red-team/commits/master.atom"),
    ("lolbas", "https://github.com/LOLBAS-Project/LOLBAS/commits/master.atom"),
    ("loldrivers", "https://github.com/magicsword-io/LOLDrivers/commits/main.atom"),
    ("exploitdb_git", "https://gitlab.com/exploit-database/exploitdb/-/commits/main?format=atom"),
    # Offensive research and exploit write-ups
    ("watchtowr", "https://labs.watchtowr.com/rss/"),
    ("rapid7", "https://www.rapid7.com/blog/rss/"),
    ("zdi_published", "https://www.zerodayinitiative.com/rss/published/"),
    ("greynoise", "https://www.greynoise.io/blog/rss.xml"),
    # Incidents and on-chain security
    ("rekt", "https://rekt.news/rss.xml"),  # HTTP 500 at probe time; kept for its coverage, health tracking will say
    ("web3_going_great", "https://www.web3isgoinggreat.com/feed"),
    ("defihacklabs", "https://github.com/SunWeb3Sec/DeFiHackLabs/commits/main.atom"),
    ("chainlight", "https://blog.chainlight.io/feed"),
    ("immunefi_medium", "https://medium.com/feed/immunefi"),
    ("trm_labs", "https://www.trmlabs.com/resources/blog/rss.xml"),
    # Cloud, software supply chain and CI
    ("wiz", "https://www.wiz.io/feed/rss.xml"),
    ("datadog_seclabs", "https://securitylabs.datadoghq.com/rss/feed.xml"),
    ("orca", "https://orca.security/resources/blog/feed/"),
    ("socket", "https://socket.dev/api/blog/feed.atom"),
    ("stepsecurity", "https://www.stepsecurity.io/blog/rss.xml"),
    ("jfrog", "https://jfrog.com/blog/feed/"),
    ("reversinglabs", "https://www.reversinglabs.com/blog/rss.xml"),
    ("checkmarx", "https://checkmarx.com/feed/"),
    ("aikido", "https://www.aikido.dev/blog/rss.xml"),
    ("sonatype", "https://www.sonatype.com/blog/rss.xml"),
    ("github_seclab", "https://github.blog/tag/github-security-lab/feed/"),
    # AI agents and prompt injection
    ("embracethered", "https://embracethered.com/blog/index.xml"),
    ("simonw_promptinj", "https://simonwillison.net/tags/prompt-injection.atom"),
    ("owasp_genai", "https://genai.owasp.org/feed/"),
    ("nvidia_cybersec", "https://developer.nvidia.com/blog/category/cybersecurity/feed/"),
    # Government and national advisories
    ("cisa_advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("cisa_ics", "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml"),
    ("ic3_psa", "https://www.ic3.gov/PSA/RSS"),
    ("canada_cyber", "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en"),
    ("ncsc_nz", "https://www.ncsc.govt.nz/rss/news/"),
    ("jpcert", "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf"),  # RSS 1.0 (RDF)
]

_RSS_SECURITY_KEYWORDS = (
    "vulnerability", "exploit", "breach", "malware", "ransomware",
    "phishing", "fraud", "attack", "cve-", "zero-day", "rce",
    "injection", "authentication", "authorization", "crypto",
    "payment", "fintech", "banking", "threat", "advisory",
    "patch", "disclosure", "apt", "supply chain", "backdoor",
    "botnet", "credential", "data leak", "scam", "bypass",
    "infostealer", "stealer", "trojan", "wiper", "spyware",
    "campaign", "actor", "nation-state", "threat actor", "ttp",
    "ioc", "indicator", "c2", "command and control", "lateral",
    "privilege escalation", "persistence", "evasion", "exfiltration",
    "unauthorized access", "security flaw", "critical flaw",
    "patch tuesday", "zero day", "proof of concept", "poc",
    # Blockchain & crypto security
    "blockchain", "defi", "smart contract", "web3", "nft",
    "reentrancy", "flash loan", "oracle manipulation", "rugpull", "rug pull",
    "bridge exploit", "bridge hack", "wallet drain", "drainer",
    "seed phrase", "private key", "mnemonic", "stolen crypto",
    "crypto hack", "defi hack", "protocol hack", "on-chain",
    "signature replay", "front-running", "mev", "sandwich attack",
    "token approval", "approval phishing", "fake token",
    "exit scam", "crypto theft", "stolen funds", "funds drained",
    # Key management & cryptography
    "hsm", "key management", "pki", "certificate", "code signing",
    "hardware wallet", "cold wallet", "ledger", "trezor", "metamask",
    "seed", "mnemonic phrase", "entropy", "nonce reuse",
    "elliptic curve", "cryptographic", "key compromise", "key leak",
    # Dark web / crimeware targeting digital assets
    "dark web", "darknet", "underground forum", "crimeware",
    "drainer kit", "wallet drainer", "drainer-as-a-service",
    "clipper", "clipboard hijack", "cryptostealer", "crypto stealer",
    "hack kit", "exploit kit", "malware kit",
    "initial access broker", "access broker",
    "redline", "raccoon stealer", "vidar", "lumma", "aurora stealer",
    "infostealer" , "wallet stealer", "crypto malware",
    "telegram bot", "telegram drainer",
    "ice phishing", "approval phishing", "permit2",
    "wallet.dat", "keystore", "metamask extension",
    "exit scam", "honeypot token", "fake token",
)


def _rss_is_relevant(title: str, description: str) -> bool:
    text = (title + " " + description).lower()
    return any(kw in text for kw in _RSS_SECURITY_KEYWORDS) or _is_fintech_relevant(text)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(el: Any, name: str) -> str:
    for child in el:
        if _local(child.tag) == name:
            return (child.text or "").strip()
    return ""


def _parse_feed(xml_text: str) -> list[tuple[str, str, str, str]]:
    """Parse an RSS 2.0, Atom or RSS 1.0 (RDF) document into (guid, title, description, link) tuples.

    Raises ValueError when the text is not a feed at all (an HTML challenge page served with HTTP 200, malformed
    XML): the caller counts that as a failed request, because a page that is not a feed says nothing about whether
    there is anything new. Elements are matched by local name, so the namespace a feed uses does not matter."""
    import xml.etree.ElementTree as _ET

    try:
        root = _ET.fromstring(xml_text)
    except _ET.ParseError as exc:
        raise ValueError(f"not a feed (XML parse error: {exc})") from exc
    kind = _local(root.tag).lower()
    if kind not in ("rss", "feed", "rdf"):
        raise ValueError(f"not a feed (root element {kind!r})")
    items: list[tuple[str, str, str, str]] = []
    for el in root.iter():
        name = _local(el.tag)
        if kind in ("rss", "rdf") and name == "item":
            title = _child_text(el, "title")
            desc = _child_text(el, "description")
            link = _child_text(el, "link")
            items.append((_child_text(el, "guid") or link, title, desc, link))
        elif kind == "feed" and name == "entry":
            title = _child_text(el, "title")
            desc = _child_text(el, "summary") or _child_text(el, "content")
            link = ""
            for child in el:
                if _local(child.tag) == "link" and child.get("href"):
                    link = child.get("href", "").strip()
                    if child.get("rel") in (None, "", "alternate"):
                        break
            items.append((_child_text(el, "id") or link, title, desc, link))
    return items


_RSS_WORKERS = 8
# A feed with no health record is new to the list. Its newest items are queued and the rest of its back catalogue is
# marked seen: queueing all of it put 2,203 candidates in the queue in one run, and a years-old post can corroborate a
# new one by accident in the correlator. Feeds list newest first.
_RSS_NEW_FEED_BACKFILL = 10


def _fetch_one_feed(feed: tuple[str, str]) -> tuple[str, str, list[tuple[str, str, str, str]] | None, str]:
    name, url = feed
    text, error = http_get_text_ex(url)
    if text is None:
        return name, url, None, error or "fetch failed"
    try:
        return name, url, _parse_feed(text), ""
    except ValueError as exc:
        note_content_failure(f"{url}: {exc}")
        return name, url, None, scrub_error(f"{url}: {exc}")[:300]


def _rss_feeds_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    """Fetch curated security and fraud/fintech RSS/Atom/RDF feeds.

    All feeds are public, no authentication or subscription required. Feeds are fetched concurrently (about 180 of
    them, sequentially a run could exceed an hour when many time out). Each feed's health is recorded in the
    committed state file: a feed that fails used to be printed to stderr and skipped, so one that had been dead for
    months looked the same as one with nothing new. Deduplicates by GUID/link and tracks processed_ids like every
    other source.
    """
    new_state = {**state, "last_run": now_iso()}
    processed = set(state.get("processed_ids", []))
    records: list[CandidateRecord] = []
    new_processed = list(processed)

    with concurrent.futures.ThreadPoolExecutor(max_workers=_RSS_WORKERS) as pool:
        results = list(pool.map(_fetch_one_feed, list(_RSS_FEEDS)))

    previous = state.get("feeds", {}) if isinstance(state.get("feeds"), dict) else {}
    health: dict[str, dict[str, Any]] = {}
    stamp = now_iso()
    for name, _url, items, error in results:
        before = previous.get(name, {}) if isinstance(previous.get(name), dict) else {}
        if items is None:
            health[name] = {
                "last_checked": stamp,
                "last_ok": before.get("last_ok"),
                "consecutive_failures": int(before.get("consecutive_failures", 0) or 0) + 1,
                "failing_since": before.get("failing_since") or stamp,
                "last_error": error,
                "items": before.get("items"),
            }
        else:
            health[name] = {
                "last_checked": stamp,
                "last_ok": stamp,
                "consecutive_failures": 0,
                "failing_since": None,
                "last_error": None,
                "items": len(items),
            }
    failing = sum(1 for h in health.values() if h["consecutive_failures"] > 0)
    new_state["feeds"] = health
    new_state["feeds_summary"] = {"configured": len(health), "ok": len(health) - failing, "failing": failing}

    for feed_name, _url, items, _error in results:
        is_new_feed = feed_name not in previous
        for position, (guid, title, desc, link) in enumerate(items or []):
            if not guid or guid in processed:
                continue
            if is_new_feed and position >= _RSS_NEW_FEED_BACKFILL:
                new_processed.append(guid)
                continue
            clean_desc = re.sub(r"<[^>]+>", " ", desc)
            clean_desc = html.unescape(clean_desc).strip()[:500]
            if not _rss_is_relevant(title, clean_desc):
                continue
            records.append(
                CandidateRecord(
                    source="rss_feeds",
                    source_id=guid,
                    fetched_at=now_iso(),
                    title=title[:200],
                    description=f"[{feed_name}] {clean_desc}",
                    severity="medium",
                    cwe=[],
                    languages=[],
                    frameworks=[feed_name],
                    references=[link] if link else [],
                    confidence=0.4,
                    proactive=True,
                )
            )
            new_processed.append(guid)

    _cap_processed(new_state, 10000)
    new_state["processed_ids"] = new_processed[-10000:]
    return records, new_state


_DEFILLAMA_HACKS_URL = "https://api.llama.fi/hacks"
_DEFILLAMA_FIRST_RUN_DAYS = 90
_DEFILLAMA_LATER_RUN_DAYS = 365


def _now_epoch() -> float:
    return time.time()


def _defillama_severity(amount: Any) -> str:
    try:
        value = float(amount)
    except (TypeError, ValueError):
        return "medium"
    if value >= 10_000_000:
        return "critical"
    if value >= 1_000_000:
        return "high"
    return "medium"


def _defillama_hacks_fetch(state: dict) -> tuple[list[CandidateRecord], dict]:
    """DeFiLlama's hacks database: DeFi and crypto incidents, each labelled with the technique that was used
    (spot-price manipulation, a leaked hot-wallet key, reentrancy), the loss, the chains and a written account.

    That is "how it was done" and not only "what was affected", which is what the other advisory sources carry.
    The database holds more than a thousand incidents, so the first run only emits the last 90 days and marks
    the rest as seen; emitting the history would spend the synthesis budget on years-old incidents."""
    data = http_get_json(_DEFILLAMA_HACKS_URL)
    if data is None:
        return [], state
    if not isinstance(data, list):
        note_content_failure(f"{_DEFILLAMA_HACKS_URL}: expected a list of incidents, got {type(data).__name__}")
        return [], state

    state["last_run"] = now_iso()
    seen = set(state.get("processed_ids", []))
    first_run = not seen and not state.get("last_successful_fetch")
    cutoff = _now_epoch() - (_DEFILLAMA_FIRST_RUN_DAYS if first_run else _DEFILLAMA_LATER_RUN_DAYS) * 86400
    records: list[CandidateRecord] = []
    for e in data:
        if not isinstance(e, dict) or not isinstance(e.get("name"), str):
            continue
        date = e.get("date")
        if not isinstance(date, (int, float)) or isinstance(date, bool):
            continue
        sid = f"defillama:{e['defillamaId']}" if e.get("defillamaId") else f"defillama:{e['name']}:{int(date)}"
        if sid in seen:
            continue
        seen.add(sid)
        state.setdefault("processed_ids", []).append(sid)
        if date < cutoff:
            continue
        technique = e.get("technique") if isinstance(e.get("technique"), str) else None
        classification = e.get("classification") if isinstance(e.get("classification"), str) else None
        chains = [c for c in (e.get("chain") or []) if isinstance(c, str)] if isinstance(e.get("chain"), list) else []
        amount = e.get("amount")
        when = _dt.datetime.fromtimestamp(date, tz=_dt.timezone.utc).strftime("%Y-%m-%d")
        parts = [f"{e['name']} suffered a security incident on {when}."]
        if technique:
            parts.append(f"Technique: {technique}.")
        if classification:
            parts.append(f"Classification: {classification}.")
        if isinstance(amount, (int, float)) and not isinstance(amount, bool):
            parts.append(f"Estimated loss: ${int(amount):,} USD.")
        if chains:
            parts.append(f"Chains: {', '.join(chains)}.")
        if isinstance(e.get("targetType"), str):
            parts.append(f"Target type: {e['targetType']}.")
        if e.get("returnedFunds"):
            parts.append(f"Funds returned: {e['returnedFunds']}.")
        if isinstance(e.get("description"), str) and e["description"].strip():
            parts.append(e["description"].strip()[:1500])
        refs = ["https://defillama.com/hacks"]
        if isinstance(e.get("source"), str) and e["source"].startswith("http"):
            refs.insert(0, e["source"])
        language = e.get("language") if isinstance(e.get("language"), str) else None
        records.append(
            CandidateRecord(
                source="defillama_hacks",
                source_id=sid,
                fetched_at=now_iso(),
                title=f"{e['name']}: {technique or classification or 'security incident'}"[:200],
                description=" ".join(parts),
                severity=_defillama_severity(amount),
                cwe=[],
                languages=[language] if language else [],
                frameworks=[x for x in (classification, technique) if x],
                references=refs,
                raw={k: e.get(k) for k in ("defillamaId", "date", "amount", "chain", "classification", "technique",
                                           "targetType", "bridgeHack", "returnedFunds")},
                confidence=0.65 if (technique or classification) else 0.4,
                proactive=True,
                standalone=bool(technique or classification),
            )
        )
    state["last_successful_fetch"] = now_iso()
    _cap_processed(state, 5000)
    return records, state


SOURCES: dict[str, dict[str, Any]] = {
    "kev": {
        "fetch": _kev_fetch,
        "poll_seconds": 900,
        "budget_usd_daily": None,
        "proactive": False,
        "description": "CISA Known Exploited Vulnerabilities",
    },
    "ghsa": {
        "fetch": _ghsa_fetch,
        "poll_seconds": 3600,
        "budget_usd_daily": 50.0,
        "proactive": False,
        "description": "GitHub Security Advisories",
    },
    "nvd": {
        "fetch": _nvd_fetch,
        "poll_seconds": 21600,
        "budget_usd_daily": 30.0,
        "proactive": False,
        "description": "NIST National Vulnerability Database",
    },
    "osv": {
        "fetch": _osv_fetch,
        "poll_seconds": 21600,
        "budget_usd_daily": 30.0,
        "proactive": False,
        "description": "OSV.dev multi-ecosystem vulnerability database",
    },
    "github_trending": {
        "fetch": _github_trending_fetch,
        "poll_seconds": 3600,
        "budget_usd_daily": 20.0,
        "proactive": True,
        "description": "GitHub trending repos with exploit/PoC topics",
    },
    "abuse_ch": {
        "fetch": _abuse_ch_fetch,
        "poll_seconds": 3600,
        "budget_usd_daily": 10.0,
        "proactive": True,
        "description": "abuse.ch ThreatFox IOC feed",
    },
    "reddit": {
        "fetch": _reddit_fetch,
        "poll_seconds": 3600,
        "budget_usd_daily": 10.0,
        "proactive": True,
        "description": "Security-related subreddits",
    },
    "mastodon": {
        "fetch": _mastodon_fetch,
        "poll_seconds": 3600,
        "budget_usd_daily": 10.0,
        "proactive": True,
        "description": "infosec.exchange Mastodon timeline",
    },
    "mailing_list": {
        "fetch": _mailing_list_fetch,
        "poll_seconds": 7200,
        "budget_usd_daily": 10.0,
        "proactive": True,
        "description": "oss-security mailing list archive",
    },
    "conference_zdi": {
        "fetch": _conference_zdi_fetch,
        "poll_seconds": 21600,
        "budget_usd_daily": 5.0,
        "proactive": True,
        "description": "Zero Day Initiative published advisories",
    },
    "newsletter": {
        "fetch": _newsletter_fetch,
        "poll_seconds": 21600,
        "budget_usd_daily": 2.0,
        "proactive": True,
        "description": "Threat/fraud newsletters via email (s3://preston-check-inbound-mail/newsletters/)",
    },
    "defillama_hacks": {
        "fetch": _defillama_hacks_fetch,
        "poll_seconds": 21600,
        "budget_usd_daily": 10.0,
        "proactive": True,
        "description": "DeFiLlama hacks database: DeFi and crypto incidents labelled with technique, loss and chain",
    },
    "rss_feeds": {
        "fetch": _rss_feeds_fetch,
        "poll_seconds": 21600,
        "budget_usd_daily": None,
        "proactive": True,
        "description": "Curated security/fraud RSS feeds (Krebs, tl;dr sec, Dark Reading, BleepingComputer, Risky Biz, HelpNetSecurity, THN, Fintech Business Weekly, Fraud.com)",
    },
    "partner_feed": {
        "fetch": _partner_feed_fetch,
        "poll_seconds": 3600,
        "budget_usd_daily": None,
        "proactive": True,
        "description": "Commercial partner threat-intel feed (stub; activate when vendor selected)",
    },
}
