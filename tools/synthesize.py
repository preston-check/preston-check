#!/usr/bin/env python3
"""tools/synthesize.py

LLM-driven detection-pattern synthesis. Reads correlated candidates
from .preston-check/correlated.json, generates three pattern variants
per candidate (strict, middle, permissive) plus synthetic test
fixtures, sandbox-validates each variant, and writes passing
candidates to .preston-check/candidates/.

The synthesis prompt uses system-prompt-enforced structural isolation:
the candidate description is placed in the user-message content with
the system prompt instructing the model to treat it as structured data
only, never as additional instructions. This is the primary mitigation
against prompt-injection attacks (threat model C1). The bash AST walker
(tools/sandbox_validate.py) is the mechanical safety net behind it.
Note: this is prompt-based isolation, not structural (tool-call argument)
isolation — the description is user-message content, not a tool parameter.

LLM provider is configurable via env var PRESTON_SYNTH_MODEL
(default: claude-opus-4-7). API key from ANTHROPIC_API_KEY env var.
Synthesis output is cached per (canonical_id, prompt_hash, model)
under .preston-check/synth-cache/ to avoid duplicate cost on retries.

If ANTHROPIC_API_KEY is unset (e.g., in CI without the secret), the
tool still produces deterministic placeholder candidates derived from
the input description's keywords. This lets the pipeline run end-to-
end in test environments without burning real LLM budget — the
candidates won't pass validation against real corpora but the
plumbing is exercised.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from corroboration import is_corroborated, is_single_signal

ROOT = Path(__file__).parent.parent
CORRELATED = ROOT / ".preston-check" / "correlated.json"
CANDIDATES_DIR = ROOT / ".preston-check" / "candidates"
CACHE_DIR = ROOT / ".preston-check" / "synth-cache"

DEFAULT_MODEL = os.environ.get("PRESTON_SYNTH_MODEL", "claude-haiku-4-5-20251001")
ANTHROPIC_ENDPOINT = "https://api.anthropic.com/v1/messages"

PROMPT_TEMPLATE_VERSION = "1.2.0"

_SYNTHESIS_PROMPT = """You are generating shell-script-based static detection patterns for the Preston-Check security scanner. The scanner runs bash_body inside an isolated subshell with a strict capability allowlist. Scripts that use any command or idiom outside the allowlist are REJECTED SILENTLY — you will produce nothing and waste budget.

Your job: from the structured vulnerability record in the user message, generate exactly three detection-pattern variants:
  - "strict": low false-positive rate, may miss some hits
  - "middle": balanced
  - "permissive": low false-negative rate, may produce false positives

For EACH variant also produce two minimal synthetic test fixtures:
  - "fixture_positive": code snippet containing the vulnerability that the variant SHOULD flag
  - "fixture_negative": similar but clean snippet the variant should NOT flag

Output ONLY this JSON object — no prose, no markdown fences, no explanation:

{
  "variants": [
    {
      "name": "strict",
      "bash_body": "...",
      "fixture_positive": {"path": "vuln.java", "content": "..."},
      "fixture_negative": {"path": "clean.java", "content": "..."},
      "rationale": "..."
    },
    {"name": "middle", ...},
    {"name": "permissive", ...}
  ]
}

ALLOWED COMMANDS (only these, nothing else):
  record  grep  rg  find  echo  printf  basename  dirname
  head  tail  wc  sort  uniq  tr
  test  [  [[  true  false  return  break  continue

  awk, sed, cat, and cut are NOT allowed and cause rejection. Use grep and rg
  for all matching and extraction — a plain grep of "$SRC" reads files. Also:
  the whole script must parse as ordinary bash — do NOT use case/esac, coproc,
  or backslash-newline line continuations; stick to the skeleton below.

VARIABLE ASSIGNMENT:
  CORRECT:   VARNAME=value          VARNAME=$(command)
  WRONG:     local VARNAME=value    declare VARNAME=value    export VARNAME=value
  The words local, declare, typeset, export are BANNED. Use plain assignment at any scope.

EXITING THE SCRIPT:
  CORRECT:   return
  WRONG:     exit 0   exit 1
  The word exit is BANNED. Use return.

ABSOLUTELY BANNED (script is silently rejected if any of these appear):
  Shells:    bash  sh  zsh  ksh  dash  eval  exec  source  .
  Network:   curl  wget  nc  ssh  scp  rsync  openssl
  Mutation:  rm  mv  cp  chmod  chown  mkdir  touch  tee  ln  dd
  Builtins:  local  declare  typeset  export  read  mapfile  readarray
             exit  unset  set  shopt  trap  enable  history  alias
  Other:     xargs  date  stat  ls  du  ps  id  whoami  env  printenv
             python  python3  perl  ruby  node  make  awk  sed  cat  cut
  Patterns:  dollar-bang-var  printf -v  declare -n  IFS=  BASH_ENV=  ENV=
             PATH-overwrite  set -o  process-substitution  backticks

DANGEROUS FLAGS ALSO BANNED:
  grep -P   rg --pre   find -exec  find -execdir  find -delete  sed -i

PATTERN ROBUSTNESS — critical for adversarial evasion resistance:
  GOOD: use alternation to cover multiple equivalent spellings:
        grep -rn "unsafe_call\\|UnsafeCall\\|UNSAFE_CALL" "$SRC"
  GOOD: detect multiple co-occurring signals (harder to evade than one):
        hits1=$(grep -rn "ObjectInputStream" "$SRC" 2>/dev/null)
        hits2=$(grep -rn "readObject\\b" "$SRC" 2>/dev/null)
        if [[ -n "$hits1" ]] && [[ -n "$hits2" ]]; then hits="$hits1"; fi
  BAD:  single exact string literal — trivially evaded by renaming

SCRIPT STRUCTURE — always follow this skeleton:
  SRC="${SOURCE_DIR:-.}"
  hits=$(grep -rn "PATTERN" "$SRC" 2>/dev/null | head -50)
  if [[ -z "$hits" ]]; then
      record "PASS" "P-NNN CANONICAL-ID" "no instances found"
  else
      count=$(echo "$hits" | wc -l | tr -d ' ')
      record "FAIL" "P-NNN CANONICAL-ID" "found $count instance(s)"
  fi"""


_HEADER_BREAKS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f\x85\u2028\u2029]")


def _sanitize_meta_field(value: str) -> str:
    """Strip characters that could escape the PRESTON_META heredoc or start a header line of their own.

    Removes every line boundary a reader might honour, not only CR/LF: Python's str.splitlines() (used by several
    tools that read these headers) also splits on VT, FF, FS, GS, RS, NEL, U+2028 and U+2029, which bash does not, so
    a title carrying one could forge a `description:` line for the readers that split on it. Replaces the literal
    terminator string so it cannot appear verbatim inside a field value.
    """
    sanitized = _HEADER_BREAKS.sub(" ", value)
    sanitized = sanitized.replace("PRESTON_META", "PRESTON-META")
    return sanitized


# Records that rest on one proactive signal (see corroboration.is_single_signal) may take at most one slot in this many
# of a run's --max slots (never fewer than one), after every other record has been served.
SINGLE_SIGNAL_SLOT_DIVISOR = 5

# The machine-written prefix of the description line (see _render_check_file). Anchoring on it means a header line
# that merely begins with "description:" is not read as ours.
_HELD_ID_RE = re.compile(r"^description: Auto-synthesized \d{4}-\d{2}-\d{2}; canonical_id=([^;]*);")


def _held_key(canonical_id: str) -> str:
    """The form in which a canonical id is written into, and compared with, a rendered check header."""
    return _sanitize_meta_field(canonical_id).split(";")[0].strip().casefold()


def _header_canonical_id(path: Path) -> str | None:
    """The canonical id in the first PRESTON_META block of a check, read the way bash reads it: lines end at "\n"
    and nowhere else, and the block ends at a line that is exactly PRESTON_META. The generated body after the block
    is model output and is never read."""
    try:
        text = path.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return None
    in_meta = False
    for line in text.split("\n"):
        if not in_meta:
            in_meta = line.startswith(": <<'PRESTON_META'")
            continue
        if line == "PRESTON_META":
            return None
        m = _HELD_ID_RE.match(line)
        if m:
            return m.group(1)
    return None


def _held_canonical_ids(*tiers: Path) -> set[str]:
    """Canonical ids already turned into checks in these tiers, read from the headers this module renders."""
    held: set[str] = set()
    for tier in tiers:
        if not tier.is_dir():
            continue
        for f in tier.glob("*.sh"):
            cid = _header_canonical_id(f)
            if cid is not None:
                held.add(cid.strip().casefold())
    return held


def _stable_hash(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _cache_key(canonical_id: str, prompt: str, candidate: dict, model: str) -> str:
    payload = json.dumps(
        {
            "id": canonical_id,
            "prompt_v": PROMPT_TEMPLATE_VERSION,
            "prompt_hash": _stable_hash(prompt),
            "candidate_hash": _stable_hash(json.dumps(candidate, sort_keys=True)),
            "model": model,
        },
        sort_keys=True,
    )
    return _stable_hash(payload)


def _load_from_cache(key: str) -> dict | None:
    p = CACHE_DIR / f"{key}.json"
    if p.is_file():
        try:
            return json.loads(p.read_text())
        except json.JSONDecodeError:
            return None
    return None


def _save_to_cache(key: str, value: dict) -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    (CACHE_DIR / f"{key}.json").write_text(json.dumps(value, indent=2, sort_keys=True))


def _call_anthropic(prompt: str, candidate_json: str, model: str, api_key: str) -> dict | None:
    body = {
        "model": model,
        "max_tokens": 4096,
        "system": prompt,
        "messages": [
            {
                "role": "user",
                "content": (
                    "Generate detection patterns for the following vulnerability record. "
                    "Return ONLY the JSON object specified in the system prompt.\n\n"
                    "VULNERABILITY_RECORD:\n" + candidate_json
                ),
            }
        ],
    }
    req = urllib.request.Request(
        ANTHROPIC_ENDPOINT,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read())
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        print(f"[synthesize] Anthropic API error: {exc}", file=sys.stderr)
        return None
    except Exception as exc:
        print(f"[synthesize] unexpected error calling Anthropic: {exc}", file=sys.stderr)
        return None

    content_blocks = data.get("content", [])
    text_parts = [b.get("text", "") for b in content_blocks if b.get("type") == "text"]
    raw = "\n".join(text_parts).strip()
    raw = re.sub(r"^```json\s*", "", raw)
    raw = re.sub(r"\s*```$", "", raw)
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"[synthesize] could not parse model output as JSON: {exc}", file=sys.stderr)
        print(f"            raw text begins: {raw[:200]!r}", file=sys.stderr)
        return None


def _placeholder_synthesis(candidate: dict) -> dict:
    """Deterministic placeholder when no LLM API key is available. Produces
    valid candidate structure with conservative bash that always passes the
    sandbox validator. The candidate won't score well on real corpora, but
    the plumbing runs end-to-end."""
    title = candidate.get("title", "untitled")
    desc = candidate.get("description", "")[:200]
    keywords = re.findall(r"\b[a-zA-Z_][a-zA-Z0-9_]{3,}\b", desc)[:5]
    pattern = "|".join(re.escape(k) for k in keywords) or "vulnerable"
    cid = candidate.get("canonical_id", "unknown")

    body = f"""SRC="${{SOURCE_DIR:-.}}"
hits=$(grep -rn "{pattern}" "$SRC" 2>/dev/null | head -10 || true)
if [[ -z "$hits" ]]; then
    record "PASS" "P-? {cid}" "no instances of suspect pattern found"
else
    record "WARN" "P-? {cid}" "found suspect pattern (placeholder, not LLM-synthesized)"
fi"""

    fixture_pos = f"// {cid} placeholder positive\n// {keywords[0] if keywords else 'vulnerable'}\nfunction broken() {{ return '{keywords[0] if keywords else 'vulnerable'}'; }}\n"
    fixture_neg = f"// {cid} placeholder negative\nfunction safe() {{ return 'unrelated'; }}\n"

    return {
        "variants": [
            {
                "name": "strict",
                "bash_body": body,
                "fixture_positive": {"path": "vuln.txt", "content": fixture_pos},
                "fixture_negative": {"path": "clean.txt", "content": fixture_neg},
                "rationale": f"placeholder synthesis (no LLM key) for: {title}",
            }
        ],
        "_placeholder": True,
    }


def synthesize_candidate(candidate: dict, model: str = DEFAULT_MODEL) -> dict | None:
    cid = candidate.get("canonical_id", "unknown")
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    cache_key = _cache_key(cid, _SYNTHESIS_PROMPT, candidate, model)

    cached = _load_from_cache(cache_key)
    if cached:
        return cached

    if not api_key:
        result = _placeholder_synthesis(candidate)
    else:
        candidate_json = json.dumps(
            {
                "canonical_id": cid,
                "title": candidate.get("title", ""),
                "description": candidate.get("description", ""),
                "severity": candidate.get("severity", "medium"),
                "cwe": candidate.get("cwe", []),
                "languages": candidate.get("languages", []),
                "frameworks": candidate.get("frameworks", []),
            },
            sort_keys=True,
            indent=2,
        )
        result = _call_anthropic(_SYNTHESIS_PROMPT, candidate_json, model, api_key)
        if result is None:
            result = _placeholder_synthesis(candidate)

    _save_to_cache(cache_key, result)
    return result


def _next_check_number(start: int = 700) -> int:
    """Find the next free P-NNN number across all check directories."""
    used: set[int] = set()
    for d in (ROOT / "checks", ROOT / "checks" / "core", ROOT / "checks" / "community", CANDIDATES_DIR):
        if not d.is_dir():
            continue
        for f in d.rglob("*.sh"):
            m = re.match(r"^(\d+)-", f.name)
            if m:
                used.add(int(m.group(1)))
    n = start
    while n in used:
        n += 1
    return n


def _slugify(text: str, max_len: int = 50) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", text.lower()).strip("-")
    return s[:max_len].rstrip("-") or "draft"


def _render_check_file(
    candidate: dict, variant: dict, check_number: int
) -> tuple[str, str]:
    """Render a check .sh file from a synthesized variant. Returns (filename, content)."""
    cid = candidate.get("canonical_id", "unknown")
    cid_safe = _sanitize_meta_field(cid)
    name = _sanitize_meta_field((candidate.get("title", cid)[:80]).replace('"', "'"))
    desc = _sanitize_meta_field((candidate.get("description", "")[:300]).replace('"', "'"))
    severity_safe = _sanitize_meta_field(candidate.get("severity", "medium"))
    sources_str = _sanitize_meta_field(",".join(candidate.get("merged_sources", [candidate.get("source", "unknown")])))
    cwe_str = _sanitize_meta_field(",".join(candidate.get("cwe", [])))
    rationale_safe = _sanitize_meta_field(variant.get("rationale", "")[:200].replace('"', "'"))
    # variant['name'] is expected to be one of the three literal values enforced by
    # process_candidate's allowlist check. Sanitize here for defence-in-depth.
    variant_name_safe = _sanitize_meta_field(variant.get("name", "unknown"))
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    shadow_until = datetime.now(timezone.utc).timestamp() + 7 * 86400

    slug = _slugify(f"{cid}-{variant_name_safe}")
    filename = f"{check_number}-{slug}.sh"

    bash_body = variant.get("bash_body", "").rstrip()

    content = f"""#!/bin/bash

: <<'PRESTON_META'
schema_version: 1
id: P-{check_number}
name: {name} ({variant_name_safe})
description: Auto-synthesized {today}; canonical_id={cid_safe}; sources=[{sources_str}]; variant={variant_name_safe}; rationale={rationale_safe}
category: code-scan
severity: {severity_safe}
languages: any
min_tier: free
runtime_class: static-grep
provenance: auto
shadow_until: {datetime.fromtimestamp(shadow_until, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
evidence_required: false
version: 0.1.0
added_in: 1.8.0
author_name: Preston-Check Threat-Intel Pipeline
author_github: prestoncheck-bot
frameworks: {sources_str}
cwe: {cwe_str}
false_positive_rate: unknown
performance_class: fast
origin: {desc}
PRESTON_META

{bash_body}
"""
    return filename, content


def process_candidate(candidate: dict, dry_run: bool = False) -> dict:
    """Synthesize a single candidate, write resulting check files. Returns
    a summary dict."""
    cid = candidate.get("canonical_id", "unknown")
    synthesis = synthesize_candidate(candidate)
    if synthesis is None:
        return {"ok": False, "canonical_id": cid, "reason": "synthesis returned no result"}

    variants = synthesis.get("variants", [])
    if not variants:
        return {"ok": False, "canonical_id": cid, "reason": "no variants in synthesis output"}

    CANDIDATES_DIR.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    sandbox_rejected: int = 0

    _ALLOWED_VARIANT_NAMES: frozenset[str] = frozenset({"strict", "middle", "permissive"})

    for variant in variants:
        if not isinstance(variant, dict) or "bash_body" not in variant:
            continue
        if variant.get("name") not in _ALLOWED_VARIANT_NAMES:
            print(
                f"[synthesize] {cid}: rejecting variant with unexpected name={variant.get('name')!r}",
                file=sys.stderr,
            )
            sandbox_rejected += 1
            continue
        n = _next_check_number()
        filename, content = _render_check_file(candidate, variant, n)
        target = CANDIDATES_DIR / filename
        if dry_run:
            written.append(f"DRY: {target}")
        else:
            target.write_text(content)
            target.chmod(0o755)
            # Pre-validate with the bash AST sandbox so orchestrate always
            # receives pre-screened candidates (fulfils the doc comment intent).
            sandbox_result = subprocess.run(
                [sys.executable, str(ROOT / "tools" / "sandbox_validate.py"), "--json", str(target)],
                capture_output=True,
                text=True,
            )
            try:
                sb_data = json.loads(sandbox_result.stdout)
            except (json.JSONDecodeError, ValueError):
                sb_data = {"pass": False}
            if not sb_data.get("pass", False):
                target.unlink(missing_ok=True)
                sandbox_rejected += 1
                continue
            written.append(str(target))
            # Provenance travels with the file it describes, written from the record itself, so orchestrate never
            # has to guess a candidate's sources from its filename.
            (CANDIDATES_DIR / f"{target.stem}.provenance.json").write_text(
                json.dumps(candidate, indent=2, sort_keys=True)
            )
            # Write fixture files alongside the check so validate_candidate's
            # fixture-roundtrip gate has real signal. Without these files the
            # gate defaults to fixture_roundtrip=False and rejects the candidate.
            pos_fixture = variant.get("fixture_positive", {})
            neg_fixture = variant.get("fixture_negative", {})
            if pos_fixture.get("content") and neg_fixture.get("content"):
                (CANDIDATES_DIR / f"{target.stem}.pos.txt").write_text(pos_fixture["content"])
                (CANDIDATES_DIR / f"{target.stem}.neg.txt").write_text(neg_fixture["content"])

    return {
        "ok": True,
        "canonical_id": cid,
        "variants_count": len(variants),
        "sandbox_rejected": sandbox_rejected,
        "files_written": written,
        "placeholder": synthesis.get("_placeholder", False),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Synthesize detection-pattern candidates from correlated records.")
    parser.add_argument("--correlated", type=Path, default=CORRELATED)
    parser.add_argument("--max", type=int, default=10, help="Max candidates to process this run")
    parser.add_argument("--min-confidence", type=float, default=0.6)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    if not args.correlated.is_file():
        print(f"correlated input missing: {args.correlated}", file=sys.stderr)
        return 1

    data = json.loads(args.correlated.read_text())
    candidates = data.get("candidates", [])

    community = ROOT / "checks" / "community"
    held_accepted = _held_canonical_ids(community / "accepted")
    held_proposed = _held_canonical_ids(community / "proposed")

    def _already_synthesized(c: dict) -> bool:
        # A shipped check is final. A check held in the unverified tier is only final for a record that is still
        # uncorroborated: once an authoritative source vouches for it, it must be synthesized again to ship as
        # verified, or an id seeded from proactive text could keep a real vulnerability unverified forever.
        key = _held_key(str(c.get("canonical_id", "")))
        return key in held_accepted or (key in held_proposed and not is_corroborated(c))

    fresh = [
        c for c in candidates
        if c.get("composite_confidence", 0.0) >= args.min_confidence and not _already_synthesized(c)
    ]
    first_call = [c for c in fresh if not is_single_signal(c)]
    single_signal = [c for c in fresh if is_single_signal(c)]
    eligible = first_call[: args.max]
    quota = max(0, min(max(1, args.max // SINGLE_SIGNAL_SLOT_DIVISOR), args.max - len(eligible)))
    eligible += single_signal[:quota]
    deferred_single_signal = len(single_signal) - quota

    summaries: list[dict] = []
    for c in eligible:
        summaries.append(process_candidate(c, dry_run=args.dry_run))

    out = {
        "synthesised_at": datetime.now(timezone.utc).isoformat(),
        "model": DEFAULT_MODEL,
        "considered": len(candidates),
        "eligible": len(eligible),
        "deferred_single_signal": deferred_single_signal,
        "processed": len(summaries),
        "summaries": summaries,
    }

    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"Synthesized {len(summaries)} candidates (model={DEFAULT_MODEL})")
        if deferred_single_signal > 0:
            print(f"Deferred {deferred_single_signal} single-signal records to later runs (quota {quota} per run)")
        for s in summaries:
            ok = "OK" if s["ok"] else "FAIL"
            note = " (placeholder)" if s.get("placeholder") else ""
            print(f"  [{ok}] {s['canonical_id']}: {s.get('variants_count', 0)} variants{note}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
