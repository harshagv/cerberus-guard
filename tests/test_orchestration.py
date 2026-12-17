import pytest

from cerberus_warden.orchestration import (
    END,
    Finding,
    FindingStatus,
    GraphError,
    RunState,
    StateGraph,
    build_loop,
)
from cerberus_warden.orchestration.state import Phase


# -- graph engine --------------------------------------------------------------------

def test_linear_graph_runs():
    g = StateGraph()
    g.add_node("a", lambda s: s + ["a"])
    g.add_node("b", lambda s: s + ["b"])
    g.set_entry("a").add_edge("a", "b").add_edge("b", END)
    assert g.compile().invoke([]) == ["a", "b"]


def test_conditional_routing():
    g = StateGraph()
    g.add_node("start", lambda s: s)
    g.add_node("even", lambda s: {**s, "r": "even"})
    g.add_node("odd", lambda s: {**s, "r": "odd"})
    g.set_entry("start")
    g.add_conditional_edges("start", lambda s: "even" if s["n"] % 2 == 0 else "odd", {"even", "odd"})
    g.add_edge("even", END).add_edge("odd", END)
    compiled = g.compile()
    assert compiled.invoke({"n": 4})["r"] == "even"
    assert compiled.invoke({"n": 3})["r"] == "odd"


def test_loop_with_step_cap():
    g = StateGraph()
    g.add_node("tick", lambda s: {**s, "n": s["n"] + 1})
    g.set_entry("tick")
    g.add_conditional_edges("tick", lambda s: END if s["n"] >= 3 else "tick", {"tick"})
    assert g.compile().invoke({"n": 0})["n"] == 3


def test_infinite_loop_is_caught():
    g = StateGraph()
    g.add_node("spin", lambda s: s)
    g.set_entry("spin").add_edge("spin", "spin")
    with pytest.raises(GraphError, match="infinite loop"):
        g.compile().invoke(None, max_steps=10)


@pytest.mark.parametrize("build,msg", [
    (lambda g: g.add_node("a", lambda s: s).compile(), "no entry"),
    (lambda g: g.add_node("a", lambda s: s).set_entry("a").add_edge("a", "ghost").compile(), "undefined node"),
    (lambda g: g.add_node("a", lambda s: s).set_entry("a").compile(), "no outgoing edge"),
])
def test_compile_validation(build, msg):
    with pytest.raises(GraphError, match=msg):
        build(StateGraph())


def test_router_must_return_declared_target():
    g = StateGraph()
    g.add_node("a", lambda s: s)
    g.set_entry("a").add_conditional_edges("a", lambda s: "nowhere", {END})
    with pytest.raises(GraphError, match="not in"):
        g.compile().invoke(None)


def test_duplicate_node_and_mixed_edges_rejected():
    g = StateGraph()
    g.add_node("a", lambda s: s)
    with pytest.raises(GraphError, match="duplicate"):
        g.add_node("a", lambda s: s)
    g.add_edge("a", END)
    with pytest.raises(GraphError, match="static edge"):
        g.add_conditional_edges("a", lambda s: END, {END})


# -- the Cerberus loop ---------------------------------------------------------------

def test_inert_loop_terminates_and_sets_emulator():
    st = build_loop().invoke(RunState(engagement_id="demo"))
    assert st.phase is Phase.DONE
    assert st.emulator_ready
    assert st.iteration == 1  # no open findings => one pass


def test_loop_repeats_until_max_iterations_with_open_findings():
    st = RunState(engagement_id="demo", max_iterations=3)
    st.ledger.add(Finding("t", "web.xss", "web", status=FindingStatus.CONFIRMED))
    out = build_loop().invoke(st)
    assert out.phase is Phase.DONE and out.iteration == 3


def test_phase_sequence_recorded():
    st = build_loop().invoke(RunState(engagement_id="demo"))
    joined = " ".join(st.notes)
    assert "[emulate]" in joined and "[find]" in joined and "[fix]" in joined


def test_fix_not_verified_without_repro_runner():
    """The retest gate never marks a fix verified without evidence (fail closed)."""
    st = RunState(engagement_id="demo", max_iterations=1)
    f = st.ledger.add(Finding("t", "web.xss", "web", status=FindingStatus.FIX_PROPOSED))
    build_loop().invoke(st)
    assert f.status is FindingStatus.FIX_PROPOSED
    assert any("retest skipped" in h.get("note", "") for h in f.history)


def test_custom_teams_are_invoked():
    calls = []

    def find(state):
        calls.append("find")
        state.ledger.add(Finding("x", "web.sqli", "web", status=FindingStatus.CONFIRMED))
        state.phase = Phase.FIX
        return state

    st = build_loop(find=find).invoke(RunState(engagement_id="demo", max_iterations=2))
    assert calls == ["find", "find"]  # looped once because a finding stayed open
    assert st.iteration == 2


def test_finding_transition_history():
    f = Finding("t", "web.xss", "web")
    f.transition(FindingStatus.CONFIRMED, "repro ok")
    f.transition(FindingStatus.FIX_PROPOSED)
    assert f.status is FindingStatus.FIX_PROPOSED
    assert [h["to"] for h in f.history] == ["confirmed", "fix_proposed"]
    assert f.history[0]["note"] == "repro ok"
