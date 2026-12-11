"""Which records are corroborated: the one definition shared by synthesize.py and orchestrate.py.

Synthesize decides what is worth paying to synthesize, orchestrate decides what ships as verified. If each kept its
own idea of "corroborated" they would drift, and a record could be synthesized as one thing and shipped as another.
"""

from __future__ import annotations

# Reactive, authoritative feeds. A record is verified only when at least one of these vouches for it; text from
# proactive sources (Reddit, Mastodon, mailing lists, RSS, GitHub trending, conferences, newsletters) is
# attacker-influenceable and is never enough on its own. See docs/pipeline-reliability.md.
AUTHORITATIVE_SOURCES: frozenset[str] = frozenset({"kev", "ghsa", "nvd", "osv"})


def _sources(meta: dict) -> set[str]:
    sources = {s for s in (meta.get("merged_sources") or []) if isinstance(s, str)}
    if not sources and isinstance(meta.get("source"), str):
        sources = {meta["source"]}
    return sources


def is_corroborated(meta: dict) -> bool:
    """Ships as verified: an authoritative source vouches and the record is not flagged as resting on proactive
    text alone (`proactive_only`) or on one curated record (`standalone_only`)."""
    if meta.get("standalone_only") or meta.get("proactive_only"):
        return False
    return bool(_sources(meta) & AUTHORITATIVE_SOURCES)


def is_single_signal(meta: dict) -> bool:
    """Rests on one proactive signal: a standalone record, or proactive text from fewer than two distinct sources.
    These are early warnings, so they get a small share of synthesis slots rather than first call on them."""
    if meta.get("standalone_only"):
        return True
    return bool(meta.get("proactive_only")) and len(_sources(meta)) < 2
