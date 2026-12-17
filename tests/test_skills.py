import pytest

from cerberus_warden.skills import (
    LIBRARY_ROOT,
    RouteQuery,
    SkillRouter,
    load_library,
    load_skills,
    split_frontmatter,
)
from cerberus_warden.skills.loader import SkillLoadError, load_skill_file
from cerberus_warden.skills.schema import Layer, SkillMeta

VALID = """\
---
id: web.demo
layer: hunt
title: Demo
summary: A demo skill.
triggers:
  keywords: [demo, example]
  techniques: ["web.demo.*"]
  asset_types: [url]
references:
  - title: OWASP WSTG
    url: https://owasp.org/wstg
---
# Body
Methodology text.
"""


def write(tmp_path, text, name="SKILL.md"):
    p = tmp_path / name
    p.write_text(text)
    return p


# -- loader --------------------------------------------------------------------------

def test_load_valid_skill(tmp_path):
    s = load_skill_file(write(tmp_path, VALID))
    assert s.id == "web.demo" and s.meta.layer is Layer.HUNT
    assert "Methodology" in s.body


def test_split_frontmatter_roundtrip():
    fm, body = split_frontmatter(VALID)
    assert "id: web.demo" in fm and body.startswith("# Body")


@pytest.mark.parametrize("text,msg", [
    ("no frontmatter here", "frontmatter"),
    ("---\nid: x\n", "not closed"),
    ("---\nid: x\nlayer: hunt\ntitle: T\nsummary: s\ntriggers:\n  keywords: [k]\nreferences:\n  - title: r\n---\n", "body"),
])
def test_bad_files_rejected(tmp_path, text, msg):
    with pytest.raises(SkillLoadError, match=msg):
        load_skill_file(write(tmp_path, text))


def test_duplicate_ids_rejected(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    write(tmp_path / "a", VALID)
    write(tmp_path / "b", VALID)
    with pytest.raises(SkillLoadError, match="duplicate skill id"):
        load_skills(tmp_path)


# -- schema rules --------------------------------------------------------------------

def test_hunt_layer_requires_citation():
    data = {"id": "x", "layer": "hunt", "title": "T", "summary": "s",
            "triggers": {"keywords": ["k"]}}
    with pytest.raises(ValueError, match="must cite"):
        SkillMeta.model_validate(data)


def test_think_layer_needs_no_citation():
    SkillMeta.model_validate({"id": "x", "layer": "think", "title": "T", "summary": "s",
                              "triggers": {"keywords": ["k"]}})


def test_triggers_cannot_be_empty():
    with pytest.raises(ValueError, match="at least one trigger"):
        SkillMeta.model_validate({"id": "x", "layer": "think", "title": "T", "summary": "s",
                                  "triggers": {}})


def test_bad_reference_url_rejected():
    with pytest.raises(ValueError, match="http"):
        SkillMeta.model_validate({"id": "x", "layer": "hunt", "title": "T", "summary": "s",
                                  "triggers": {"keywords": ["k"]},
                                  "references": [{"title": "r", "url": "ftp://x"}]})


def test_unknown_audience_rejected():
    with pytest.raises(ValueError, match="unknown audience"):
        SkillMeta.model_validate({"id": "x", "layer": "think", "title": "T", "summary": "s",
                                  "audience": ["wizard"], "triggers": {"keywords": ["k"]}})


# -- router --------------------------------------------------------------------------

def router(tmp_path):
    for i, t in enumerate(["web.demo", "web.other"]):
        d = tmp_path / str(i)
        d.mkdir()
        write(d, VALID.replace("web.demo", t))
    return SkillRouter(load_skills(tmp_path))


def test_technique_match_scores_highest(tmp_path):
    r = router(tmp_path)
    m = r.match(RouteQuery(technique="web.demo.sqli"), limit=1)
    assert m and m[0].skill.id == "web.demo"
    assert m[0].score >= 10


def test_keyword_match(tmp_path):
    r = router(tmp_path)
    m = r.match(RouteQuery(text="show me the demo example"))
    assert m and "keywords" in m[0].reasons[0] or any("keyword" in x for x in m[0].reasons)


def test_declared_technique_mismatch_excludes(tmp_path):
    """A skill that declares techniques but matches none is not returned on a technique query."""
    r = router(tmp_path)
    assert r.match(RouteQuery(technique="cloud.iam.enum")) == []


def test_layer_and_team_filters(tmp_path):
    r = router(tmp_path)
    assert r.match(RouteQuery(text="demo", layers=("think",))) == []
    # audience defaults to empty on these demo skills, so a team filter still lets them through
    assert r.match(RouteQuery(text="demo", team="finder"))


def test_no_match_returns_empty(tmp_path):
    assert router(tmp_path).match(RouteQuery(text="completely unrelated words")) == []


# -- the shipped library -------------------------------------------------------------

def test_library_loads_and_is_covered():
    r = load_library()
    ids = {s.id for s in r.skills}
    assert {"think.methodology", "web.access-control", "web.ssrf", "perimeter.identity",
            "ship.reporting"} <= ids


def test_every_hunt_perimeter_skill_is_cited():
    for s in load_skills(LIBRARY_ROOT):
        if s.meta.layer.needs_citation:
            assert s.meta.references, f"{s.id} must cite a source"


@pytest.mark.parametrize("text,expect,hint", [
    ("sql injection in the login form", "web.injection", {}),
    ("stored xss in comments", "web.xss", {}),
    ("the webhook fetches an internal url", "web.ssrf", {}),
    ("okta sso conditional access gap", "perimeter.identity", {}),
    ("is the fortinet ssl-vpn patched", "perimeter.edge-appliances", {}),
    ("how should I write up this finding", "ship.reporting", {}),
    ("help me build a threat model attack tree", "think.threat-modeling", {}),
])
def test_library_routes_descriptions(text, expect, hint):
    r = load_library()
    top = r.match(RouteQuery(text=text, **hint), limit=1)
    assert top and top[0].skill.id == expect, f"{text!r} routed to {top[0].skill.id if top else None}"
