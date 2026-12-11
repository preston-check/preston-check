#!/usr/bin/env python3
"""tools/ingest_common.py

Shared helpers for the threat-intel ingestion layer. Every source
ingester (reactive: KEV, GHSA, NVD, OSV; proactive tier 1: GitHub
trending, abuse.ch, Reddit, Mastodon, oss-security mailing list,
ZDI; tier-3 stub: partner feed) goes through the helpers here for:

  - Per-source state persistence under .preston-check/state/{source}.json
  - Per-source queue output under .preston-check/queue/{source}-{ts}.json
  - HTTP fetch with timeout, user-agent, and basic retry
  - The CandidateRecord schema (the normalised intermediate object the
    synthesizer consumes regardless of which source produced it)
  - Per-source budget tracking against per-day USD caps

The threat model (M1) requires per-source state isolation so concurrent
runs across sources can't corrupt each other; this is enforced
structurally by the path layout — there is no shared file across
sources.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypedDict


# The one definition of a CVE id, used wherever a record is tagged or grouped by CVE. Case-insensitive (feeds write
# both cases) and normalised to upper case; bounded so a longer number or a word that merely ends in "cve" is not cut
# into a different, real-looking id. Two definitions of "the same incident" is how a record gets grouped with, or
# attributed to, the wrong one.
CVE_ID_RE = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,}(?!\d)", re.IGNORECASE)


def find_cve(text: str) -> str | None:
    m = CVE_ID_RE.search(text)
    return m.group(0).upper() if m else None

ROOT = Path(__file__).parent.parent
STATE_DIR = ROOT / ".preston-check" / "state"
QUEUE_DIR = ROOT / ".preston-check" / "queue"
BUDGET_FILE = ROOT / ".preston-check" / "budget.json"

USER_AGENT = "preston-check-ingest/1.0 (+https://preston-check.com/)"
HTTP_TIMEOUT = 30


class CandidateRecord(TypedDict, total=False):
    """Normalised candidate-record schema. Every source's fetch() returns a
    list of these; the synthesizer consumes them uniformly."""

    source: str
    source_id: str
    fetched_at: str
    title: str
    description: str
    severity: str
    cwe: list[str]
    languages: list[str]
    frameworks: list[str]
    references: list[str]
    raw: dict[str, Any]
    confidence: float
    proactive: bool
    # A curated, structured record that has no CVE to corroborate it (see tools/correlator.py).
    standalone: bool


def _ensure_dirs() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    QUEUE_DIR.mkdir(parents=True, exist_ok=True)


def load_state(source_id: str) -> dict[str, Any]:
    _ensure_dirs()
    path = STATE_DIR / f"{source_id}.json"
    if not path.is_file():
        return {
            "source_id": source_id,
            "last_run": None,
            "last_successful_fetch": None,
            "processed_ids": [],
            "stats": {"total_fetched": 0, "total_relevant": 0},
        }
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError:
        return {
            "source_id": source_id,
            "last_run": None,
            "last_successful_fetch": None,
            "processed_ids": [],
            "stats": {"total_fetched": 0, "total_relevant": 0},
            "_recovered_from_corruption": True,
        }


def save_state(source_id: str, state: dict[str, Any]) -> None:
    _ensure_dirs()
    path = STATE_DIR / f"{source_id}.json"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True))
    os.replace(tmp, path)


def write_queue_batch(source_id: str, records: list[CandidateRecord]) -> Path:
    """Write a batch of candidate records to the queue. Filename is
    deterministic for reproducibility but timestamp-suffixed for ordering."""
    _ensure_dirs()
    if not records:
        empty_path = QUEUE_DIR / f"{source_id}-{int(time.time())}-empty.json"
        empty_path.write_text("[]")
        return empty_path
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = QUEUE_DIR / f"{source_id}-{ts}.json"
    path.write_text(json.dumps(records, indent=2, sort_keys=True))
    return path


# --- fetch health -----------------------------------------------------------
# A failed HTTP fetch used to be indistinguishable from "nothing new": the helpers
# below returned None, fetchers returned no records, and the run reported success.
# ThreatFox's export URL returned HTTP 410 for 50 days and "1/1 sources succeeded"
# every hour. The helpers now count every request, so the runner can tell a source
# that hit nothing new from a source that could not reach anything.
_FETCH_LOG: dict[str, Any] = {"attempts": 0, "failures": 0, "errors": []}
# Feeds are fetched concurrently, so the counters are updated under a lock: an unlocked += loses updates.
_FETCH_LOCK = threading.Lock()


def reset_fetch_log() -> None:
    with _FETCH_LOCK:
        _FETCH_LOG["attempts"] = 0
        _FETCH_LOG["failures"] = 0
        _FETCH_LOG["errors"] = []


_SECRET_ENV_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH", re.IGNORECASE)
_URL_QUERY = re.compile(r"([?#]\S*?)(:?)(\s|$)")


def _secret_forms() -> set[str]:
    """Every spelling of each secret-looking environment value that an exception could echo:
    the value, its stripped form and each of its lines (a secret stored with a trailing
    newline is echoed escaped, never byte-for-byte), plus the escaped and URL-encoded forms."""
    forms: set[str] = set()
    for name, value in os.environ.items():
        if not _SECRET_ENV_NAME.search(name):
            continue
        for part in {value, value.strip(), *(ln.strip() for ln in value.splitlines())}:
            if len(part) < 6:
                continue
            forms.update({part, repr(part)[1:-1], urllib.parse.quote(part, safe="")})
    return forms


def scrub_error(message: str) -> str:
    """Make an error message safe to write into a committed state file: remove the value
    of every secret-looking environment variable (an invalid header value is echoed back
    by http.client, key included) and drop URL query strings, where API keys travel."""
    for form in sorted(_secret_forms(), key=len, reverse=True):
        message = message.replace(form, "[redacted]")
    return _URL_QUERY.sub(lambda m: "?[query removed]" + m.group(2) + m.group(3), message)


def note_fetch(ok: bool, message: str = "") -> None:
    """Record one outbound request made on behalf of the current source."""
    with _FETCH_LOCK:
        _FETCH_LOG["attempts"] += 1
        if not ok:
            _FETCH_LOG["failures"] += 1
            if len(_FETCH_LOG["errors"]) < 5:
                _FETCH_LOG["errors"].append(scrub_error(message)[:300])


def note_content_failure(message: str) -> None:
    """The request succeeded (it is already counted as an attempt) but the response was not what the source needs:
    an HTML challenge page with HTTP 200 where a feed was expected. Counts it as a failure without a second attempt,
    so a run in which every response was unusable still reads as a failed source."""
    with _FETCH_LOCK:
        _FETCH_LOG["failures"] += 1
        if len(_FETCH_LOG["errors"]) < 5:
            _FETCH_LOG["errors"].append(scrub_error(message)[:300])


def fetch_log() -> dict[str, Any]:
    with _FETCH_LOCK:
        return {
            "attempts": _FETCH_LOG["attempts"],
            "failures": _FETCH_LOG["failures"],
            "errors": list(_FETCH_LOG["errors"]),
        }


def http_get_json(
    url: str,
    headers: dict[str, str] | None = None,
    retries: int = 2,
    timeout: int = HTTP_TIMEOUT,
) -> dict[str, Any] | None:
    """GET a URL expected to return JSON. Returns None on failure (caller
    decides whether to retry next cycle vs fail-loud)."""
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        h.update(headers)
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
                parsed = json.loads(data) if data else None
                note_fetch(True)
                return parsed
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(1 + attempt * 2)
                continue
        except json.JSONDecodeError as exc:
            last_err = exc
            break
        except Exception as exc:
            last_err = exc
            break
    print(f"[ingest_common] http_get_json failed for {url}: {last_err}", file=sys.stderr)
    note_fetch(False, f"{url}: {last_err}")
    return None


def http_get_text_ex(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: int = HTTP_TIMEOUT,
) -> tuple[str | None, str]:
    """GET a URL and return (text, "") or (None, error). The error is scrubbed (secret values and URL query strings
    removed), so a caller can keep it in a committed state file."""
    h = {"User-Agent": USER_AGENT}
    if headers:
        h.update(headers)
    try:
        req = urllib.request.Request(url, headers=h)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="replace")
            note_fetch(True)
            return text, ""
    except Exception as exc:
        print(f"[ingest_common] http_get_text failed for {url}: {exc}", file=sys.stderr)
        note_fetch(False, f"{url}: {exc}")
        return None, scrub_error(f"{url}: {exc}")[:300]


def http_get_text(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: int = HTTP_TIMEOUT,
) -> str | None:
    """GET a URL and return the body as text (e.g., for RSS feeds, mailing
    list archives, etc.)."""
    return http_get_text_ex(url, headers, timeout)[0]


def load_budget() -> dict[str, dict[str, float]]:
    """Load the per-source daily budget tracker."""
    _ensure_dirs()
    if not BUDGET_FILE.is_file():
        return {}
    try:
        return json.loads(BUDGET_FILE.read_text())
    except json.JSONDecodeError:
        return {}


def save_budget(budget: dict[str, dict[str, float]]) -> None:
    _ensure_dirs()
    tmp = BUDGET_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(budget, indent=2, sort_keys=True))
    os.replace(tmp, BUDGET_FILE)


def check_budget(source_id: str, daily_cap_usd: float | None) -> tuple[bool, float]:
    """Return (within_budget, current_spend) for the source's today bucket."""
    if daily_cap_usd is None:
        return True, 0.0
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    budget = load_budget()
    bucket = budget.get(source_id, {})
    spend = bucket.get(today, 0.0)
    return spend < daily_cap_usd, spend


def record_spend(source_id: str, amount_usd: float) -> None:
    """Record an LLM/API spend against the source's daily bucket. Cleans up
    bucket entries older than 7 days."""
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    budget = load_budget()
    bucket = budget.setdefault(source_id, {})
    bucket[today] = round(bucket.get(today, 0.0) + amount_usd, 4)
    cutoff = (datetime.now(timezone.utc).timestamp() - 7 * 86400)
    keep = {}
    for date_key, value in bucket.items():
        try:
            ts = datetime.strptime(date_key, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
            if ts >= cutoff:
                keep[date_key] = value
        except ValueError:
            keep[date_key] = value
    budget[source_id] = keep
    save_budget(budget)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
