from __future__ import annotations

import json

import pytest

from cerberus_warden.research import (
    Candidate,
    CandidateStatus,
    FileSource,
    ItemKind,
    RawItem,
    ResearchPaths,
    StaticSource,
    ingest,
    promote,
    probe_backed_check,
    run_cycle,
    synthesize,
    validate,
    validate_all,
)
from cerberus_warden.skills.loader import load_skills


def _item(id_, technique=None, url="https://example.org/x", title="T", summary="s"):
    return RawItem(id=id_, source="test", kind=ItemKind.REPORT, title=title, url=url,
                   summary=summary, technique_hint=technique)


# -- ingest --------------------------------------------------------------------------

def test_ingest_drops_uncited_and_writes_kb(tmp_path):
    good = _item("A", "web.injection.sqli.boolean")
    uncited = RawItem(id="B", source="test", kind=ItemKind.REPORT, title="no url", url="")
    items = ingest([StaticSource([good, uncited])], tmp_path / "kb")
    ids = {i.id for i in items}
    assert ids == {"A"}  # uncited dropped
    assert (tmp_path / "kb" / "A.json").exists()
    assert "example.org" in json.loads((tmp_path / "kb" / "A.json").read_text())["url"]


def test_ingest_dedupes_by_id(tmp_path):
    a1 = _item("A", "web.xss.reflected", title="first")
    a2 = _item("A", "web.xss.reflected", title="second")
    items = ingest([StaticSource([a1]), StaticSource([a2])], tmp_path / "kb")
    assert len(items) == 1 and items[0].title == "first"  # first wins


def test_filesource_reads_json(tmp_path):
    feed = tmp_path / "feeds"
    feed.mkdir()
    (feed / "f.json").write_text(json.dumps([
        {"id": "C1", "title": "SQLi", "url": "https://e/1", "technique": "web.injection.sqli.boolean"},
        {"title": "no url"},
    ]))
    items = FileSource(feed).fetch()
    assert [i.id for i in items] == ["C1"]  # the url-less record is skipped
    assert items[0].technique_hint == "web.injection.sqli.boolean"


# -- synthesize ----------------------------------------------------------------------

def test_synthesize_clusters_by_family():
    items = [
        _item("A", "web.injection.sqli.boolean"),
        _item("B", "web.injection.sqli.time"),
        _item("C", "web.xss.reflected"),
        _item("D", None),  # no hint -> not clustered
    ]
    cands = synthesize(items)
    by_id = {c.id: c for c in cands}
    assert set(by_id) == {"web.injection.emerging", "web.xss.emerging"}
    inj = by_id["web.injection.emerging"]
    assert len(inj.source_ids) == 2 and inj.layer == "hunt"
    assert inj.references and all(r["url"] for r in inj.references)


# -- validate ------------------------------------------------------------------------

def test_validate_reproduces_backed_technique():
    [c] = synthesize([_item("A", "web.injection.sqli.boolean")])
    validate(c)  # default probe_backed_check: web range has a sqli probe
    assert c.status is CandidateStatus.VALIDATED


def test_validate_quarantines_unbacked_technique():
    [c] = synthesize([_item("A", "cloud.iam.privesc")])
    validate(c)
    assert c.status is CandidateStatus.QUARANTINED and "reproduce" in c.notes


def test_validate_quarantines_uncited_candidate():
    c = Candidate(id="x.y", layer="hunt", title="t", summary="s", technique="web.injection",
                  keywords=["k"], references=[], body="b", source_ids=[])
    validate(c, repro_check=lambda _c: True)
    assert c.status is CandidateStatus.QUARANTINED and "malformed" in c.notes


def test_probe_backed_check_family_match():
    backed = Candidate(id="a", layer="hunt", title="t", summary="s",
                       technique="web.injection", keywords=["k"], references=[{"title": "t", "url": "https://e"}],
                       body="b", source_ids=[])
    unbacked = Candidate(id="b", layer="cloud", title="t", summary="s",
                         technique="cloud.iam.privesc", keywords=["k"], references=[{"title": "t", "url": "https://e"}],
                         body="b", source_ids=[])
    assert probe_backed_check(backed) and not probe_backed_check(unbacked)


# -- promote -----------------------------------------------------------------------

def test_promote_writes_validated_skill_that_loads(tmp_path):
    cands = validate_all(synthesize([_item("A", "web.injection.sqli.boolean")]))
    promoted, quarantined = promote(cands, skills_root=tmp_path / "skills",
                                    quarantine_dir=tmp_path / "q")
    assert [c.id for c in promoted] == ["web.injection.emerging"]
    loaded = {s.id for s in load_skills(tmp_path / "skills")}
    assert "web.injection.emerging" in loaded


def test_promote_quarantines_unvalidated(tmp_path):
    cands = validate_all(synthesize([_item("A", "cloud.iam.privesc")]))
    promoted, quarantined = promote(cands, skills_root=tmp_path / "skills", quarantine_dir=tmp_path / "q")
    assert promoted == [] and [c.id for c in quarantined] == ["cloud.iam.emerging"]
    assert (tmp_path / "q" / "cloud.iam.emerging.md").exists()


def test_promote_never_overwrites_curated(tmp_path):
    skills = tmp_path / "skills"
    cands = validate_all(synthesize([_item("A", "web.injection.sqli.boolean")]))
    promote(cands, skills_root=skills, quarantine_dir=tmp_path / "q")  # first promote
    cands2 = validate_all(synthesize([_item("A", "web.injection.sqli.boolean")]))
    promoted, quarantined = promote(cands2, skills_root=skills, quarantine_dir=tmp_path / "q2")
    assert promoted == [] and any("already owns" in c.notes for c in quarantined)


# -- cycle + digest ------------------------------------------------------------------

def test_cycle_dry_run_changes_no_library(tmp_path):
    paths = ResearchPaths.under(tmp_path / "research", tmp_path / "skills")
    src = StaticSource([_item("A", "web.injection.sqli.boolean"), _item("B", "cloud.iam.privesc")])
    result = run_cycle([src], paths, promote=False)
    assert result.dry_run and result.promoted == []
    assert not (tmp_path / "skills").exists() or not any((tmp_path / "skills").rglob("SKILL.md"))
    assert result.digest_path.exists()
    assert any(c.status is CandidateStatus.VALIDATED for c in result.candidates)


def test_cycle_promote_merges_validated(tmp_path):
    paths = ResearchPaths.under(tmp_path / "research", tmp_path / "skills")
    src = StaticSource([_item("A", "web.injection.sqli.boolean"), _item("B", "cloud.iam.privesc")])
    result = run_cycle([src], paths, promote=True)
    assert result.promoted and result.promoted[0].id == "web.injection.emerging"
    assert [c.id for c in result.quarantined] == ["cloud.iam.emerging"]
    text = result.digest_path.read_text()
    assert "Ingested: **2**" in text and "Promoted: **1**" in text
