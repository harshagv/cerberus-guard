"""Ingest: pull disclosed advisories / CVEs / reports into a local, cited knowledge base.

Sources are pluggable. The only source exercised offline (and in tests) is a FileSource that
reads JSON feed files the operator has placed under an ingest directory — so the engine never
reaches the network unless an operator wires a network source in explicitly. A documented
HTTP source stub shows where a real feed (NVD, a vendor advisory feed) would plug in, but it
is never called by the engine or tests.

Hard rule: an item without a citation (a source URL) is dropped. Everything the platform
learns must be traceable to a public source.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol

from .schema import ItemKind, RawItem


class Source(Protocol):
    name: str

    def fetch(self) -> list[RawItem]: ...


class StaticSource:
    """A source backed by an in-memory list (used by tests and by callers that already hold
    normalized items)."""

    def __init__(self, items: list[RawItem], name: str = "static"):
        self.name = name
        self._items = items

    def fetch(self) -> list[RawItem]:
        return list(self._items)


class FileSource:
    """Reads JSON files from a directory. Each file is either a list of item objects or a
    single object. Unknown keys are ignored; missing url/title => the item is skipped."""

    def __init__(self, directory: Path | str):
        self.directory = Path(directory)
        self.name = f"file:{self.directory.name}"

    def fetch(self) -> list[RawItem]:
        items: list[RawItem] = []
        if not self.directory.exists():
            return items
        for path in sorted(self.directory.glob("*.json")):
            try:
                data = json.loads(path.read_text())
            except json.JSONDecodeError:
                continue
            records = data if isinstance(data, list) else [data]
            for rec in records:
                item = _coerce(rec, source=f"file:{path.name}")
                if item is not None:
                    items.append(item)
        return items


class HttpSourceStub:
    """Placeholder for a real feed (e.g. NVD/CVE, a vendor PSIRT). Not wired into the engine;
    an operator must implement fetch() against their chosen feed and accept the network egress.
    Documented here so the integration point is explicit rather than hidden."""

    def __init__(self, url: str):
        self.url = url
        self.name = f"http:{url}"

    def fetch(self) -> list[RawItem]:  # pragma: no cover - intentionally not implemented
        raise NotImplementedError(
            "Network ingest is opt-in. Implement fetch() against your feed and ensure the "
            "egress is permitted by your environment and engagement policy.")


def _coerce(rec: dict, *, source: str) -> RawItem | None:
    if not isinstance(rec, dict):
        return None
    url = rec.get("url") or rec.get("reference")
    title = rec.get("title") or rec.get("name")
    if not url or not title:
        return None  # uncited or untitled -> dropped
    kind_raw = (rec.get("kind") or "report").lower()
    try:
        kind = ItemKind(kind_raw)
    except ValueError:
        kind = ItemKind.REPORT
    item_id = rec.get("id") or rec.get("cve") or _slug(title)
    return RawItem(
        id=str(item_id), source=source, kind=kind, title=str(title), url=str(url),
        summary=str(rec.get("summary", "")), published=rec.get("published"),
        technique_hint=rec.get("technique_hint") or rec.get("technique"),
        tags=list(rec.get("tags", [])))


def _slug(text: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in text.lower()).strip("-")[:48]


def ingest(sources: list[Source], kb_dir: Path | str) -> list[RawItem]:
    """Fetch from all sources, dedupe by id (first wins), and write each cited item into the
    knowledge base as <id>.json. Returns the normalized, deduped items."""
    kb = Path(kb_dir)
    kb.mkdir(parents=True, exist_ok=True)
    seen: dict[str, RawItem] = {}
    for src in sources:
        for item in src.fetch():
            if not item.url or not item.title:
                continue  # hard rule: uncited/untitled items are never ingested
            seen.setdefault(item.id, item)
    for item in seen.values():
        (kb / f"{item.id}.json").write_text(json.dumps(item.to_dict(), indent=2))
    return list(seen.values())
