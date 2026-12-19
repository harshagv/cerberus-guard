"""The three team nodes and the Cerberus loop topology.

Topology (the continuous purple loop from the spec):

    START → emulate → find → fix → retest → score → (loop back to find | END)

Teams are injected as callables so the loop is testable without models or tools. Phase 1
ships inert default teams (they record that they ran and advance the phase); Phase 3 replaces
them with model-driven agents that read/write the findings ledger through the control plane.

A hard rule the orchestrator enforces regardless of team logic: **no fix is accepted until
its reproduction fails against it**. That gate lives in `retest`, in code, not in a team.
"""

from __future__ import annotations

from collections.abc import Callable

from .graph import END, StateGraph
from .state import FindingStatus, Phase, RunState

TeamNode = Callable[[RunState], RunState]


def _default_emulate(state: RunState) -> RunState:
    state.emulator_ready = True
    state.phase = Phase.FIND
    state.note(f"[emulate] range ready (iteration {state.iteration})")
    return state


def _default_find(state: RunState) -> RunState:
    state.phase = Phase.FIX
    state.note("[find] no finder agent wired yet (Phase 3)")
    return state


def _default_fix(state: RunState) -> RunState:
    state.phase = Phase.RETEST
    state.note("[fix] no fixer agent wired yet (Phase 3)")
    return state


def _default_score(state: RunState) -> RunState:
    state.phase = Phase.SCORE
    state.note("[score] scorecard emitter lands in Phase 4")
    return state


def retest(state: RunState) -> RunState:
    """Control-plane gate: a proposed fix is accepted only if its repro now fails.

    This is deterministic and team-independent. Phase 3 supplies the actual repro runner via
    `repro_runner`; the default treats any proposed fix as still failing (not yet verified),
    so nothing is ever marked verified without real evidence.
    """
    for finding in state.ledger.by_status(FindingStatus.FIX_PROPOSED):
        # Default: no runner => cannot prove the fix, so it stays FIX_PROPOSED (fail closed).
        finding.transition(FindingStatus.FIX_PROPOSED, "retest skipped: no repro runner (Phase 3)")
    state.phase = Phase.SCORE
    return state


def _should_continue(state: RunState) -> str:
    state.iteration += 1
    if state.iteration >= state.max_iterations or not state.ledger.open_for_fix:
        state.phase = Phase.DONE
        return END
    state.phase = Phase.FIND
    return "find"


def build_loop(
    *,
    emulate: TeamNode = _default_emulate,
    find: TeamNode = _default_find,
    fix: TeamNode = _default_fix,
    retest_node: TeamNode = retest,
    score: TeamNode = _default_score,
):
    """Wire and compile the emulate → find → fix → retest → score loop."""
    g: StateGraph[RunState] = StateGraph()
    g.add_node("emulate", emulate)
    g.add_node("find", find)
    g.add_node("fix", fix)
    g.add_node("retest", retest_node)
    g.add_node("score", score)
    g.set_entry("emulate")
    g.add_edge("emulate", "find")
    g.add_edge("find", "fix")
    g.add_edge("fix", "retest")
    g.add_edge("retest", "score")
    g.add_conditional_edges("score", _should_continue, {"find", END})
    return g.compile()
