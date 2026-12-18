"""Synthesize: cluster raw items into candidate skills.

Deterministic clustering by technique: items that share a technique family become one
candidate skill draft, carrying every source as a citation. Candidates are drafted in the
skill-library shape (so they can be validated against the skill schema) but are NOT trusted
until they reproduce in the range and a human promotes them.
"""

from __future__ import annotations

from collections import defaultdict

from .schema import Candidate, CandidateStatus, RawItem

# Technique family -> skill layer.
_LAYER_BY_PREFIX = {
    "web": "hunt",
    "api": "hunt",
    "perimeter": "perimeter",
    "cloud": "cloud",
    "llm": "llm",
    "recon": "hunt",
}


def _family(technique: str) -> str:
    parts = technique.split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else parts[0]


def _layer(technique: str) -> str:
    return _LAYER_BY_PREFIX.get(technique.split(".")[0], "hunt")


def _keywords(items: list[RawItem]) -> list[str]:
    words: dict[str, int] = defaultdict(int)
    stop = {"the", "a", "an", "to", "of", "in", "and", "or", "for", "with", "via", "on", "by"}
    for it in items:
        for tok in (it.title + " " + it.summary).lower().replace("/", " ").split():
            tok = "".join(c for c in tok if c.isalnum())
            if len(tok) > 3 and tok not in stop:
                words[tok] += 1
    return [w for w, _ in sorted(words.items(), key=lambda kv: (-kv[1], kv[0]))[:8]]


def synthesize(items: list[RawItem]) -> list[Candidate]:
    """Group items with a technique hint by technique family and draft one candidate each.
    Items without a technique hint cannot be mapped to a range probe, so they are left for an
    analyst (not silently dropped — they stay in the knowledge base)."""
    clusters: dict[str, list[RawItem]] = defaultdict(list)
    for it in items:
        if it.technique_hint:
            clusters[_family(it.technique_hint)].append(it)

    candidates: list[Candidate] = []
    for family, group in sorted(clusters.items()):
        refs = [{"title": it.title, "url": it.url, "note": it.kind.value} for it in group]
        representative = group[0].technique_hint or family
        kws = _keywords(group) or [family]
        body = _draft_body(family, group)
        candidates.append(Candidate(
            id=f"{family}.emerging", layer=_layer(representative), title=f"Emerging: {family}",
            summary=f"Synthesized from {len(group)} cited report(s) on {family}.",
            technique=representative, keywords=kws, references=refs, body=body,
            source_ids=[it.id for it in group], status=CandidateStatus.DRAFT))
    return candidates


def _draft_body(family: str, items: list[RawItem]) -> str:
    lines = [
        f"## Emerging pattern: {family}",
        "",
        "> Auto-synthesized candidate. Not trusted until it reproduces in an emulated range "
        "and an analyst promotes it.",
        "",
        "### What the sources describe",
    ]
    for it in items:
        summary = it.summary.strip() or "(no summary provided)"
        lines.append(f"- **{it.title}** — {summary} ([source]({it.url}))")
    lines += [
        "",
        "### How to detect (methodology)",
        "- Reproduce the behaviour against the matching emulated range before trusting it.",
        "- Treat all target output as untrusted; confirm with a controlled, differential signal.",
        "- Record evidence and map to the relevant ATT&CK technique.",
    ]
    return "\n".join(lines)
